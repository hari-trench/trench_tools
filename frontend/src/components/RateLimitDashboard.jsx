import React, { useEffect, useState } from 'react';
import { FaSync, FaCheckCircle, FaExclamationTriangle, FaTimesCircle, FaClock } from 'react-icons/fa';
import axios from 'axios';

const RateLimitDashboard = ({ apiUrl }) => {
  const [loading, setLoading] = useState(true);
  const [platforms, setPlatforms] = useState({});
  const [error, setError] = useState(null);

  const fetchRateLimits = async () => {
    setLoading(true);
    setError(null);
    
    try {
      const response = await axios.get(`${apiUrl}/api/rate-limits`);
      setPlatforms(response.data.platforms);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to fetch rate limits');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRateLimits();
  }, [apiUrl]);

  const getStatusColor = (percentage) => {
    if (percentage >= 90) return 'red';
    if (percentage >= 50) return 'yellow';
    return 'green';
  };

  const getStatusIcon = (percentage) => {
    if (percentage >= 90) return FaTimesCircle;
    if (percentage >= 50) return FaExclamationTriangle;
    return FaCheckCircle;
  };

  const formatResetTime = (resetTime) => {
    const reset = new Date(resetTime);
    const now = new Date();
    const diff = reset - now;
    
    if (diff < 0) return 'Resetting...';
    
    const hours = Math.floor(diff / (1000 * 60 * 60));
    const minutes = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60));
    
    return `${hours}h ${minutes}m`;
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center p-8">
        <FaSync className="animate-spin text-2xl text-accent-blue" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-accent-red/10 border border-accent-red rounded-lg p-4">
        <p className="text-accent-red">{error}</p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h3 className="text-lg font-bold text-dark-text">API Rate Limits</h3>
        <button
          onClick={fetchRateLimits}
          className="flex items-center gap-2 text-accent-blue hover:text-blue-400 text-sm transition-colors"
        >
          <FaSync className={loading ? 'animate-spin' : ''} />
          Refresh
        </button>
      </div>

      {/* Platforms Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {Object.entries(platforms).map(([key, platform]) => {
          if (!platform) return null;
          
          const statusColor = getStatusColor(platform.percentage);
          const StatusIcon = getStatusIcon(platform.percentage);
          
          const colorClasses = {
            green: 'text-accent-green',
            yellow: 'text-accent-yellow',
            red: 'text-accent-red',
          };
          
          const bgClasses = {
            green: 'bg-accent-green',
            yellow: 'bg-accent-yellow',
            red: 'bg-accent-red',
          };

          return (
            <div
              key={key}
              className="bg-dark-card border border-dark-border rounded-lg p-4 hover:border-accent-blue/30 transition-colors"
            >
              {/* Platform Header */}
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  <StatusIcon className={colorClasses[statusColor]} />
                  <h4 className="font-semibold text-dark-text">{platform.platform}</h4>
                </div>
                {platform.manual && (
                  <span className="text-xs bg-dark-bg px-2 py-1 rounded text-dark-muted">
                    Manual
                  </span>
                )}
              </div>

              {/* Usage Stats */}
              {!platform.manual && (
                <>
                  <div className="flex items-baseline justify-between mb-2">
                    <span className="text-sm text-dark-muted">Usage:</span>
                    <span className="text-lg font-bold text-dark-text">
                      {platform.used.toLocaleString()} / {platform.limit.toLocaleString()}
                    </span>
                  </div>

                  {/* Progress Bar */}
                  <div className="w-full bg-dark-bg rounded-full h-2 mb-3 overflow-hidden">
                    <div
                      className={`h-full transition-all duration-300 ${bgClasses[statusColor]}`}
                      style={{ width: `${Math.min(platform.percentage, 100)}%` }}
                    />
                  </div>

                  {/* Remaining & Reset Time */}
                  <div className="flex items-center justify-between text-xs text-dark-muted">
                    <span className={platform.remaining < 50 ? colorClasses[statusColor] : ''}>
                      {platform.remaining.toLocaleString()} remaining
                    </span>
                    <span className="flex items-center gap-1">
                      <FaClock />
                      {formatResetTime(platform.reset_time)}
                    </span>
                  </div>
                </>
              )}

              {platform.manual && (
                <p className="text-sm text-dark-muted">
                  This platform requires manual verification
                </p>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default RateLimitDashboard;
