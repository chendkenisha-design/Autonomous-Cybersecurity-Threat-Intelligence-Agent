import { useState } from "react";
import Layout from "./components/Layout.jsx";
import { LoadingState } from "./components/UI.jsx";
import { useAuth } from "./context/AuthContext.jsx";
import IncidentResponsePage from "./pages/IncidentResponsePage.jsx";
import InvestigationPage from "./pages/InvestigationPage.jsx";
import LoginPage from "./pages/LoginPage.jsx";
import MLOpsPage from "./pages/MLOpsPage.jsx";
import OverviewPage from "./pages/OverviewPage.jsx";
import RiskAssessmentPage from "./pages/RiskAssessmentPage.jsx";
import ThreatDetectionPage from "./pages/ThreatDetectionPage.jsx";
import ThreatIntelPage from "./pages/ThreatIntelPage.jsx";

export default function App() {
  const { token, user, loading } = useAuth();
  const [activePage, setActivePage] = useState("overview");

  if (loading) {
    return (
      <div className="min-h-screen bg-soc-bg flex items-center justify-center">
        <LoadingState label="Restoring SOC session..." />
      </div>
    );
  }

  if (!token || !user) {
    return <LoginPage />;
  }

  const renderPage = () => {
    switch (activePage) {
      case "overview":
        return <OverviewPage onNavigate={setActivePage} />;
      case "detection":
        return <ThreatDetectionPage />;
      case "investigation":
        return <InvestigationPage />;
      case "intel":
        return <ThreatIntelPage />;
      case "risk":
        return <RiskAssessmentPage />;
      case "response":
        return <IncidentResponsePage />;
      case "mlops":
        return <MLOpsPage />;
      default:
        return <OverviewPage onNavigate={setActivePage} />;
    }
  };

  return (
    <Layout activePage={activePage} onNavigate={setActivePage}>
      {renderPage()}
    </Layout>
  );
}
