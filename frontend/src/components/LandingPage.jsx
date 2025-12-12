import React from 'react';
import { useNavigate } from 'react-router-dom';
import { FaNetworkWired, FaHashtag, FaGlobe, FaLink } from 'react-icons/fa';
import CategoryCard from './CategoryCard';

const LandingPage = () => {
  const navigate = useNavigate();
  const [rateLimits, setRateLimits] = React.useState({});
  const [loading, setLoading] = React.useState(true);

  const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

  const categories = [
    {
      id: 'ip',
      title: 'IP Address',
      icon: FaNetworkWired,
      description: 'Analyze IP addresses across threat intelligence platforms',
      color: 'blue',
    },
    {
      id: 'hash',
      title: 'File Hash',
      icon: FaHashtag,
      description: 'Check file hashes for malware and threats',
      color: 'purple',
    },
    {
      id: 'domain',
      title: 'Domain',
      icon: FaGlobe,
      description: 'Investigate domain reputation and security',
      color: 'green',
    },
    {
      id: 'url',
      title: 'URL',
      icon: FaLink,
      description: 'Scan URLs for phishing and malicious content',
      color: 'red',
    },
  ];

  React.useEffect(() => {
    fetchRateLimits();
  }, []);

  const fetchRateLimits = async () => {
    try {
      const response = await fetch(`${API_URL}/api/rate-limits`);
      const data = await response.json();
      setRateLimits(data.platforms || {});
    } catch (error) {
      console.error('Failed to fetch rate limits:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleCategoryClick = (categoryId) => {
    navigate(`/analyze/${categoryId}`);
  };

  // Map platforms to categories with display names
  const getCategoryTools = (categoryId) => {
    const toolMap = {
      ip: [
        { key: 'virustotal', name: 'VirusTotal' },
        { key: 'abuseipdb', name: 'AbuseIPDB' },
        { key: 'ibm_xforce', name: 'IBM XForce' },
        { key: 'mxtoolbox', name: 'MXToolbox' },
        { key: 'alienvault_otx', name: 'AlienVault OTX' },
        { key: 'proxycheck', name: 'ProxyCheck.io' }
      ],
      hash: [
        { key: 'virustotal', name: 'VirusTotal' },
        { key: 'hybrid_analysis', name: 'Hybrid Analysis' }
      ],
      domain: [
        { key: 'virustotal', name: 'VirusTotal' },
        { key: 'mxtoolbox', name: 'MXToolbox' }
      ],
      url: [
        { key: 'virustotal', name: 'VirusTotal' },
        { key: 'urlscan_io', name: 'URLScan.io' }
      ]
    };

    const tools = [];
    toolMap[categoryId]?.forEach(({ key, name }) => {
      if (rateLimits[key]) {
        const limit = rateLimits[key];
        tools.push({
          name: limit.platform,
          used: limit.used,
          total: limit.limit,
          period: getPeriodText(limit.reset_time),
          configured: true
        });
      } else {
        tools.push({
          name: name,
          configured: false
        });
      }
    });

    return tools;
  };

  const getPeriodText = (resetTime) => {
    const reset = new Date(resetTime);
    const now = new Date();
    const diffDays = Math.ceil((reset - now) / (1000 * 60 * 60 * 24));
    
    if (diffDays > 25) return 'month';
    return 'day';
  };

  const getStatusColor = (used, total) => {
    if (typeof total === 'string') return 'text-dark-muted';
    const percentage = (used / total) * 100;
    if (percentage > 95) return 'text-accent-red';
    if (percentage > 80) return 'text-accent-yellow';
    return 'text-accent-green';
  };

  const getStatusBgColor = (used, total) => {
    if (typeof total === 'string') return 'bg-dark-muted/10';
    const percentage = (used / total) * 100;
    if (percentage > 95) return 'bg-accent-red/10';
    if (percentage > 80) return 'bg-accent-yellow/10';
    return 'bg-accent-green/10';
  };

  return (
    <div className="min-h-screen flex flex-col items-center p-8">
      {/* Header */}
      <div className="text-center mb-12 mt-8">
        <h1 className="text-5xl font-bold mb-4 bg-gradient-to-r from-accent-blue to-accent-green bg-clip-text text-transparent">
          Trench SOC Tools
        </h1>
        <p className="text-xl text-dark-muted">
          Multi-Platform Threat Intelligence Portal
        </p>
      </div>

      {/* Category Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 max-w-7xl w-full mb-12">
        {categories.map((category) => (
          <CategoryCard
            key={category.id}
            {...category}
            onClick={() => handleCategoryClick(category.id)}
          />
        ))}
      </div>

      {/* Configured Tools Section */}
      <div className="max-w-7xl w-full">
        <div className="bg-dark-card border border-dark-border rounded-xl p-6">
          <h2 className="text-2xl font-bold mb-6 flex items-center gap-2">
            <span className="text-accent-blue">⚙️</span>
            Configured Tools
          </h2>
          
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {categories.map((category) => {
              const categoryTools = getCategoryTools(category.id);
              
              if (categoryTools.length === 0) return null;

              return (
                <div key={category.id} className="bg-dark-bg border border-dark-border rounded-lg p-4">
                  <div className="flex items-center gap-2 mb-4">
                    <category.icon className={`text-accent-${category.color}`} />
                    <h3 className="font-bold text-lg">{category.title} Tools</h3>
                    <span className="ml-auto text-xs text-dark-muted bg-dark-card px-2 py-1 rounded">
                      {categoryTools.length} platform{categoryTools.length !== 1 ? 's' : ''}
                    </span>
                  </div>
                  
                  <div className="space-y-2">
                    {categoryTools.map((tool, idx) => (
                      <div 
                        key={idx}
                        className={`p-3 rounded-lg ${
                          tool.configured 
                            ? getStatusBgColor(tool.used, tool.total) 
                            : 'bg-dark-border/30'
                        } border border-dark-border`}
                      >
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-medium text-sm">{tool.name}</span>
                          {tool.configured ? (
                            <span className={`text-xs font-mono ${getStatusColor(tool.used, tool.total)}`}>
                              {`${tool.total - tool.used}/${tool.total}`}
                              {tool.period && ` ${tool.period}`}
                            </span>
                          ) : (
                            <span className="text-xs text-dark-muted italic">Not Configured</span>
                          )}
                        </div>
                        {tool.configured && (
                          <div className="w-full h-1.5 bg-dark-bg rounded-full overflow-hidden">
                            <div 
                              className={`h-full ${
                                (tool.used / tool.total * 100) > 95 ? 'bg-accent-red' :
                                (tool.used / tool.total * 100) > 80 ? 'bg-accent-yellow' :
                                'bg-accent-green'
                              }`}
                              style={{ width: `${(tool.used / tool.total) * 100}%` }}
                            />
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Footer */}
      <footer className="mt-16 w-full border-t border-dark-border">
        <div className="max-w-7xl mx-auto px-8 py-8">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-8 mb-6">
            {/* About Section */}
            <div>
              <h3 className="text-lg font-bold text-accent-blue mb-3">Trench SOC Tools</h3>
              <p className="text-dark-muted text-sm leading-relaxed">
                Multi-platform threat intelligence analysis tool designed exclusively for Trench teams.
              </p>
            </div>

          </div>

          {/* Bottom Bar */}
          <div className="border-t border-dark-border pt-6 mt-6">
            <div className="flex flex-col md:flex-row justify-between items-center text-dark-muted text-xs">
              <p>© {new Date().getFullYear()} Trench SOC Tools.</p>
              <p className="mt-2 md:mt-0">
                For internal use only • Authorized personnel • Confidential
              </p>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
};

export default LandingPage;
