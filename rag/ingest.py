"""Document ingestion, PDF/TXT/MD/JSON extraction, metadata parsing, and chunking."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".pdf", ".json"})

_MITRE_PATTERN = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
_CVE_PATTERN = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.I)


@dataclass
class DocumentChunk:
    """Single indexed chunk with full provenance metadata for citations."""

    chunk_id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)


def _extract_header_metadata(raw_text: str, file_path: Path) -> tuple[dict[str, str], str]:
    """Parse optional `Source:`, `Document-ID:`, `URL:` headers at top of text/markdown files."""
    metadata: dict[str, str] = {
        "source_name": _infer_source_name(file_path.name),
        "document_title": file_path.stem.replace("_", " ").replace("-", " ").title(),
        "document_id": file_path.stem.upper(),
        "source_url": "",
        "filename": file_path.name,
    }
    lines = raw_text.splitlines()
    body_start = 0
    for idx, line in enumerate(lines[:6]):
        stripped = line.strip()
        if not stripped:
            body_start = idx + 1
            break
        lower = stripped.lower()
        if lower.startswith("source:"):
            metadata["source_name"] = stripped.split(":", 1)[1].strip()
            body_start = idx + 1
        elif lower.startswith("document-id:"):
            metadata["document_id"] = stripped.split(":", 1)[1].strip()
            body_start = idx + 1
        elif lower.startswith("url:"):
            metadata["source_url"] = stripped.split(":", 1)[1].strip()
            body_start = idx + 1
        else:
            break

    body = "\n".join(lines[body_start:]).strip() or raw_text.strip()
    # Promote first Markdown H1 heading as document title when present
    for line in body.splitlines()[:5]:
        if line.strip().startswith("# "):
            metadata["document_title"] = line.strip()[2:].strip()
            break
    return metadata, body


def _infer_source_name(filename: str) -> str:
    lower = filename.lower()
    if "mitre" in lower or "attack" in lower:
        return "MITRE ATT&CK"
    if "nist" in lower:
        return "NIST"
    if "cisa" in lower:
        return "CISA"
    if "playbook" in lower or "ir" in lower:
        return "SOC IR Playbook"
    return "Security Manual"


def extract_text_from_file(file_path: Path) -> str:
    """Extract clean text from .md, .txt, .pdf, or .json files."""
    suffix = file_path.suffix.lower()
    if suffix in (".md", ".txt"):
        return file_path.read_text(encoding="utf-8", errors="replace")
    if suffix == ".json":
        data = json.loads(file_path.read_text(encoding="utf-8", errors="replace"))
        return json.dumps(data, indent=2, ensure_ascii=False)
    if suffix == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(str(file_path))
        pages = [page.extract_text() or "" for page in reader.pages]
        return "\n\n".join(p.strip() for p in pages if p.strip())
    raise ValueError(f"Unsupported file extension for RAG ingestion: {suffix}")


def chunk_text(
    text: str,
    chunk_size: int = 800,
    chunk_overlap: int = 120,
) -> list[str]:
    """Split text along section/paragraph boundaries with overlap to keep context intact."""
    if chunk_overlap >= chunk_size:
        raise ValueError("chunk_overlap must be smaller than chunk_size.")

    cleaned = text.replace("\r\n", "\n").strip()
    if not cleaned:
        return []

    # Split first by Markdown headings or double newlines
    sections = [s.strip() for s in re.split(r"\n(?=#{1,3}\s)|\n{2,}", cleaned) if s.strip()]

    chunks: list[str] = []
    current = ""
    for section in sections:
        if len(section) > chunk_size:
            # Flush buffer first, then slice long section with sliding window
            if current:
                chunks.append(current.strip())
                current = ""
            start = 0
            while start < len(section):
                end = min(start + chunk_size, len(section))
                piece = section[start:end].strip()
                if piece:
                    chunks.append(piece)
                if end == len(section):
                    break
                start = max(end - chunk_overlap, start + 1)
            continue

        candidate = f"{current}\n\n{section}".strip() if current else section
        if len(candidate) <= chunk_size:
            current = candidate
        else:
            chunks.append(current.strip())
            tail = current[-chunk_overlap:].strip() if chunk_overlap > 0 else ""
            current = f"{tail}\n\n{section}".strip() if tail and len(tail) + len(section) < chunk_size else section

    if current.strip():
        chunks.append(current.strip())
    return chunks


def _deterministic_chunk_id(doc_id: str, chunk_index: int, chunk_body: str) -> str:
    """Stable SHA-256 ID so re-ingesting identical documents never duplicates chunks."""
    digest = hashlib.sha256(f"{doc_id}|{chunk_index}|{chunk_body}".encode()).hexdigest()[:24]
    return f"{doc_id.lower()}_{chunk_index}_{digest}"


def ingest_file(
    file_path: Path,
    chunk_size: int = 800,
    chunk_overlap: int = 120,
) -> list[DocumentChunk]:
    """Load, parse metadata, extract MITRE/CVE tags, and chunk a single document."""
    raw = extract_text_from_file(file_path)
    base_meta, body = _extract_header_metadata(raw, file_path)
    pieces = chunk_text(body, chunk_size=chunk_size, chunk_overlap=chunk_overlap)

    result: list[DocumentChunk] = []
    for idx, piece in enumerate(pieces):
        mitre_ids = sorted(set(_MITRE_PATTERN.findall(piece)))
        cve_ids = sorted(set(m.upper() for m in _CVE_PATTERN.findall(piece)))
        # Keep ChromaDB metadata flat (strings/ints/bools only)
        meta: dict[str, Any] = {
            **base_meta,
            "chunk_index": idx,
            "mitre_technique_id": mitre_ids[0] if mitre_ids else "",
            "mitre_ids_csv": ",".join(mitre_ids),
            "cve_ids_csv": ",".join(cve_ids),
            "is_verified_source": True,
        }
        chunk_id = _deterministic_chunk_id(base_meta["document_id"], idx, piece)
        result.append(DocumentChunk(chunk_id=chunk_id, text=piece, metadata=meta))
    return result


def ingest_directory(
    directory: Path,
    chunk_size: int = 800,
    chunk_overlap: int = 120,
) -> list[DocumentChunk]:
    """Recursively ingest all supported cybersecurity documents from a folder."""
    target = Path(directory)
    if not target.exists():
        raise FileNotFoundError(f"Knowledge base directory not found: {target}")

    all_chunks: list[DocumentChunk] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        try:
            chunks = ingest_file(path, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
            logger.info("Ingested %s -> %d chunks", path.name, len(chunks))
            all_chunks.extend(chunks)
        except Exception as exc:
            logger.warning("Skipping %s due to extraction error: %s", path.name, exc)
    return all_chunks
