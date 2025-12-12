import React from 'react';

const OverallAssessment = ({ consensus }) => {
  if (!consensus || consensus.total_tools === 0) {
    return null;
  }

  const { overall_status, total_tools, clean, suspicious, malicious, recommendation } = consensus;

  // Color schemes based on overall status
  const statusColors = {
    'CLEAN': {
      bg: 'bg-green-50',
      border: 'border-green-500',
      text: 'text-green-700',
      icon: '✓',
      gradient: 'from-green-500 to-green-600'
    },
    'SUSPICIOUS': {
      bg: 'bg-yellow-50',
      border: 'border-yellow-500',
      text: 'text-yellow-700',
      icon: '⚠',
      gradient: 'from-yellow-500 to-yellow-600'
    },
    'MALICIOUS': {
      bg: 'bg-red-50',
      border: 'border-red-500',
      text: 'text-red-700',
      icon: '✖',
      gradient: 'from-red-500 to-red-600'
    },
    'UNKNOWN': {
      bg: 'bg-gray-50',
      border: 'border-gray-500',
      text: 'text-gray-700',
      icon: '?',
      gradient: 'from-gray-500 to-gray-600'
    }
  };

  const currentStatus = statusColors[overall_status] || statusColors['UNKNOWN'];

  return (
    <div className={`${currentStatus.bg} border-2 ${currentStatus.border} rounded-lg shadow-lg p-6 mb-6`}>
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className={`text-3xl bg-gradient-to-r ${currentStatus.gradient} text-white w-12 h-12 rounded-full flex items-center justify-center font-bold`}>
            {currentStatus.icon}
          </div>
          <div>
            <h2 className="text-xl font-bold text-gray-800">🛡️ OVERALL THREAT ASSESSMENT</h2>
            <p className={`text-2xl font-bold ${currentStatus.text} mt-1`}>
              Status: {overall_status}
            </p>
          </div>
        </div>
      </div>

      <div className="border-t-2 border-gray-200 pt-4 mb-4"></div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Left side - Counts */}
        <div>
          <p className="text-gray-700 font-semibold mb-3">
            {total_tools} tools analyzed
          </p>
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <span className="text-green-600 font-bold">●</span>
              <span className="text-gray-800">
                {clean}/{total_tools} Clean
              </span>
              <div className="flex-1 bg-gray-200 rounded-full h-2 ml-2">
                <div 
                  className="bg-green-500 h-2 rounded-full transition-all duration-500"
                  style={{ width: `${(clean / total_tools) * 100}%` }}
                ></div>
              </div>
            </div>
            
            <div className="flex items-center gap-2">
              <span className="text-yellow-600 font-bold">●</span>
              <span className="text-gray-800">
                {suspicious}/{total_tools} Suspicious
              </span>
              <div className="flex-1 bg-gray-200 rounded-full h-2 ml-2">
                <div 
                  className="bg-yellow-500 h-2 rounded-full transition-all duration-500"
                  style={{ width: `${(suspicious / total_tools) * 100}%` }}
                ></div>
              </div>
            </div>
            
            <div className="flex items-center gap-2">
              <span className="text-red-600 font-bold">●</span>
              <span className="text-gray-800">
                {malicious}/{total_tools} Malicious
              </span>
              <div className="flex-1 bg-gray-200 rounded-full h-2 ml-2">
                <div 
                  className="bg-red-500 h-2 rounded-full transition-all duration-500"
                  style={{ width: `${(malicious / total_tools) * 100}%` }}
                ></div>
              </div>
            </div>
          </div>
        </div>

        {/* Right side - Recommendation */}
        <div className="flex items-center justify-center">
          <div className={`${currentStatus.bg} border ${currentStatus.border} rounded-lg p-4 w-full`}>
            <p className="text-sm text-gray-600 font-semibold mb-2">Recommendation</p>
            <p className={`text-lg font-bold ${currentStatus.text}`}>
              {recommendation}
            </p>
          </div>
        </div>
      </div>

      {/* Summary bar at bottom */}
      <div className="mt-4 pt-4 border-t border-gray-200">
        <div className="flex items-center justify-center gap-6 text-sm text-gray-600">
          <span className="flex items-center gap-1">
            <span className="text-green-600 font-bold text-lg">✓</span>
            {((clean / total_tools) * 100).toFixed(0)}% Clean
          </span>
          <span className="flex items-center gap-1">
            <span className="text-yellow-600 font-bold text-lg">⚠</span>
            {((suspicious / total_tools) * 100).toFixed(0)}% Suspicious
          </span>
          <span className="flex items-center gap-1">
            <span className="text-red-600 font-bold text-lg">✖</span>
            {((malicious / total_tools) * 100).toFixed(0)}% Malicious
          </span>
        </div>
      </div>
    </div>
  );
};

export default OverallAssessment;
