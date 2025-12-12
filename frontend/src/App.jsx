import React from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import LandingPage from './components/LandingPage';
import InputForm from './components/InputForm';
import ResultsDashboard from './components/ResultsDashboard';

function App() {
  return (
    <Router>
      <div className="min-h-screen bg-dark-bg">
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/analyze/:type" element={<InputForm />} />
          <Route path="/results/:type" element={<ResultsDashboard />} />
        </Routes>
      </div>
    </Router>
  );
}

export default App;
