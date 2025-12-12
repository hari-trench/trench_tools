import React from 'react';
import { FaSpinner } from 'react-icons/fa';

const LoadingScreen = ({ type }) => {
  const typeLabels = {
    ip: 'IP Address',
    hash: 'File Hash',
    domain: 'Domain',
    url: 'URL',
  };

  const platforms = {
    ip: [
      'VirusTotal',
      'AbuseIPDB',
      'IBM XForce',
      'Cisco Talos',
      'IP Void',
      'MXToolbox',
      'AlienVault OTX',
      'Shodan',
    ],
    hash: ['VirusTotal', 'Hybrid Analysis', 'FileScan.IO'],
    domain: ['VirusTotal', 'MXToolbox', 'Cisco Talos', 'URLVoid'],
    url: ['VirusTotal', 'URLVoid', 'Browserling Sandbox', 'URLScan.io'],
  };

  return (
    <div className="fixed inset-0 bg-dark-bg/95 backdrop-blur-sm flex items-center justify-center z-50">
      <div className="bg-dark-card border border-dark-border rounded-xl p-8 max-w-md w-full mx-4">
        {/* Header */}
        <div className="text-center mb-8">
          <div className="flex items-center justify-center mb-4">
            <FaSpinner className="text-5xl text-accent-blue animate-spin" />
          </div>
          <h2 className="text-2xl font-bold mb-2">Analyzing {typeLabels[type]}</h2>
          <p className="text-dark-muted">
            Checking across {platforms[type].length} platforms...
          </p>
        </div>

        {/* Platform Status */}
        <div className="space-y-3">
          {platforms[type].map((platform, index) => (
            <div
              key={platform}
              className="flex items-center justify-between bg-dark-bg rounded-lg p-3"
            >
              <span className="text-sm">{platform}</span>
              <div className="flex items-center gap-2">
                <FaSpinner className="text-accent-blue animate-spin text-sm" />
                <span className="text-xs text-dark-muted">Loading...</span>
              </div>
            </div>
          ))}
        </div>

        {/* Progress Bar */}
        <div className="mt-6">
          <div className="h-2 bg-dark-bg rounded-full overflow-hidden">
            <div className="h-full bg-gradient-to-r from-accent-blue to-accent-green animate-pulse-slow"></div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default LoadingScreen;
