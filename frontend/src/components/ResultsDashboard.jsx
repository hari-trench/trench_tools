import React, { useState } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import { FaArrowLeft, FaFileDownload, FaChevronDown, FaChevronUp } from 'react-icons/fa';
import ResultCard from './ResultCard';
import OverallAssessment from './OverallAssessment';
import axios from 'axios';

const ResultsDashboard = () => {
  const { type } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const initialResults = location.state?.results || [];
  const inputs = location.state?.inputs || [];

  const [results, setResults] = useState(initialResults);
  const [expandedItems, setExpandedItems] = useState({});

  const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

  // Handle re-analyze for specific platform
  const handleReanalyze = async (platform, input, resultIndex) => {
    try {
      if (platform === 'virustotal') {
        // Use dedicated re-analyze endpoint for VirusTotal
        const endpoint = `${API_URL}/api/reanalyze/virustotal/${type}`;
        const response = await axios.post(endpoint, { inputs: [input] });
        
        if (response.data && response.data.success) {
          const newPlatformData = response.data.result;
          
          // Add re-analyzed timestamp
          newPlatformData.reanalyzed_at = new Date().toISOString();
          
          // Update the specific platform result
          setResults(prevResults => {
            const updatedResults = [...prevResults];
            const currentResults = updatedResults[resultIndex].results;
            currentResults[platform] = newPlatformData;
            
            // Recalculate consensus with updated data
            const consensus = calculateConsensus(currentResults);
            
            updatedResults[resultIndex] = {
              ...updatedResults[resultIndex],
              results: currentResults,
              consensus: consensus
            };
            return updatedResults;
          });
        }
      }
    } catch (error) {
      console.error('Re-analyze failed:', error);
      alert('Failed to re-analyze. Please try again.');
    }
  };
  
  // Calculate consensus locally
  const calculateConsensus = (platformResults) => {
    let clean = 0, suspicious = 0, malicious = 0, total = 0;
    
    Object.values(platformResults).forEach(result => {
      if (result.status === 'success') {
        total++;
        const threat = result.threat_level?.toLowerCase();
        if (threat === 'clean') clean++;
        else if (threat === 'suspicious') suspicious++;
        else if (threat === 'malicious') malicious++;
      }
    });
    
    const maliciousPercentage = (malicious / total) * 100;
    const cleanPercentage = (clean / total) * 100;
    
    let overall_status, recommendation;
    if (maliciousPercentage >= 50) {
      overall_status = 'MALICIOUS';
      recommendation = 'Block immediately';
    } else if (malicious >= 1 || (suspicious / total * 100) >= 50) {
      overall_status = 'SUSPICIOUS';
      recommendation = 'Investigate further';
    } else if (cleanPercentage >= 70) {
      overall_status = 'CLEAN';
      recommendation = 'No threats detected';
    } else {
      overall_status = 'SUSPICIOUS';
      recommendation = 'Investigate further';
    }
    
    return { overall_status, total_tools: total, clean, suspicious, malicious, recommendation };
  };

  const typeLabels = {
    ip: 'IP Address',
    hash: 'File Hash',
    domain: 'Domain',
    url: 'URL',
  };

  const toggleExpand = (index) => {
    setExpandedItems((prev) => ({
      ...prev,
      [index]: !prev[index],
    }));
  };

  const exportResults = () => {
    const dataStr = JSON.stringify(results, null, 2);
    const dataBlob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `soc-analysis-${type}-${Date.now()}.json`;
    link.click();
  };

  if (!results || results.length === 0) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="text-center">
          <h2 className="text-2xl font-bold mb-4">No Results</h2>
          <button
            onClick={() => navigate(`/analyze/${type}`)}
            className="text-accent-blue hover:underline"
          >
            Go back to analysis
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen p-8">
      {/* Header */}
      <div className="flex items-center justify-between mb-8">
        <div className="flex items-center">
          <button
            onClick={() => navigate(`/analyze/${type}`)}
            className="flex items-center text-accent-blue hover:text-blue-400 transition-colors"
          >
            <FaArrowLeft className="mr-2" />
            Back to Input
          </button>
          <h1 className="text-3xl font-bold ml-8">
            {typeLabels[type]} Analysis Results
          </h1>
        </div>
        <button
          onClick={exportResults}
          className="flex items-center gap-2 bg-accent-green hover:bg-green-600 text-white px-4 py-2 rounded-lg transition-all"
        >
          <FaFileDownload />
          Export Results
        </button>
      </div>

      {/* Results Summary */}
      <div className="mb-6 bg-dark-card border border-dark-border rounded-lg p-4">
        <p className="text-dark-muted">
          Analyzed <span className="text-accent-blue font-semibold">{results.length}</span>{' '}
          {typeLabels[type].toLowerCase()}
          {results.length !== 1 ? 'es' : ''}: {inputs.join(', ')}
        </p>
      </div>

      {/* Results List */}
      <div className="space-y-6 max-w-7xl mx-auto">
        {results.map((result, index) => (
          <div key={index} className="bg-dark-card border border-dark-border rounded-xl overflow-hidden">
            {/* Item Header */}
            <div
              className="flex items-center justify-between p-6 cursor-pointer hover:bg-dark-bg transition-colors"
              onClick={() => toggleExpand(index)}
            >
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-2">
                  <h2 className="text-2xl font-bold font-mono">{result.input}</h2>
                  {/* Overall Status Badge */}
                  {result.consensus && result.consensus.overall_status && (
                    <span className={`px-3 py-1 rounded-full text-xs font-bold ${
                      result.consensus.overall_status === 'CLEAN' ? 'bg-green-500 text-white' :
                      result.consensus.overall_status === 'SUSPICIOUS' ? 'bg-yellow-500 text-black' :
                      result.consensus.overall_status === 'MALICIOUS' ? 'bg-red-500 text-white' :
                      'bg-gray-500 text-white'
                    }`}>
                      {result.consensus.overall_status === 'CLEAN' ? '✓' :
                       result.consensus.overall_status === 'SUSPICIOUS' ? '⚠' :
                       result.consensus.overall_status === 'MALICIOUS' ? '✖' : '?'} {result.consensus.overall_status}
                    </span>
                  )}
                </div>
                <p className="text-sm text-dark-muted">
                  Analyzed at {new Date(result.timestamp).toLocaleString()}
                </p>
              </div>
              <button className="text-2xl text-accent-blue">
                {expandedItems[index] ? <FaChevronUp /> : <FaChevronDown />}
              </button>
            </div>

            {/* Platform Results */}
            {expandedItems[index] && (
              <div className="border-t border-dark-border p-6">
                {/* Overall Assessment - Show at top */}
                {result.consensus && (
                  <OverallAssessment consensus={result.consensus} />
                )}
                
                {/* Individual Platform Results */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {Object.entries(result.results).map(([platform, data]) => (
                    <ResultCard
                      key={platform}
                      platform={platform}
                      data={data}
                      type={type}
                      input={result.input}
                      onReanalyze={(plat, inp) => handleReanalyze(plat, inp, index)}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};

export default ResultsDashboard;
