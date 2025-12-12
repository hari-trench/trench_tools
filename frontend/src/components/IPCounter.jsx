import React from 'react';
import { FaCheckCircle, FaExclamationTriangle, FaTimesCircle } from 'react-icons/fa';

const IPCounter = ({ count, limit = 50 }) => {
  const percentage = (count / limit) * 100;
  
  const getStatus = () => {
    if (count === 0) return { color: 'text-dark-muted', icon: null, message: 'No IPs entered' };
    if (count > limit) return { color: 'text-accent-red', icon: FaTimesCircle, message: 'Limit exceeded!' };
    if (count >= limit * 0.8) return { color: 'text-accent-yellow', icon: FaExclamationTriangle, message: 'Nearing limit' };
    return { color: 'text-accent-green', icon: FaCheckCircle, message: 'Within limit' };
  };

  const status = getStatus();
  const StatusIcon = status.icon;

  return (
    <div className="bg-dark-card border border-dark-border rounded-lg p-4">
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center gap-2">
          {StatusIcon && <StatusIcon className={status.color} />}
          <span className="text-sm font-semibold text-dark-text">IP Count</span>
        </div>
        <span className={`text-lg font-bold ${status.color}`}>
          {count}/{limit}
        </span>
      </div>

      {/* Progress Bar */}
      <div className="w-full bg-dark-bg rounded-full h-2 mb-2 overflow-hidden">
        <div
          className={`h-full transition-all duration-300 ${
            count > limit
              ? 'bg-accent-red'
              : percentage >= 80
              ? 'bg-accent-yellow'
              : 'bg-accent-green'
          }`}
          style={{ width: `${Math.min(percentage, 100)}%` }}
        />
      </div>

      <p className={`text-xs ${status.color}`}>{status.message}</p>
    </div>
  );
};

export default IPCounter;
