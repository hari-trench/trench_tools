import React, { useState } from 'react';
import { FaCheckCircle, FaExclamationTriangle, FaTimesCircle, FaQuestionCircle, FaChevronDown, FaChevronUp, FaExternalLinkAlt } from 'react-icons/fa';
import ThreatIndicator from './ThreatIndicator';

const ResultCard = ({ platform, data, type, onReanalyze, input }) => {
  const [expanded, setExpanded] = useState(false);
  const [loading, setLoading] = useState(false);

  const platformNames = {
    virustotal: 'VirusTotal',
    abuseipdb: 'AbuseIPDB',
    ibm_xforce: 'IBM XForce',
    mxtoolbox: 'MXToolbox',
    alienvault_otx: 'AlienVault OTX',
    shodan: 'Shodan',
    hybrid_analysis: 'Hybrid Analysis',
    urlscan_io: 'URLScan.io',
    proxycheck: 'ProxyCheck.io',
  };

  // Get threat level badge colors and labels
  const getThreatBadge = (threatLevel) => {
    const badges = {
      clean: { bg: 'bg-green-500', text: 'text-white', label: 'CLEAN' },
      suspicious: { bg: 'bg-yellow-500', text: 'text-black', label: 'SUSPICIOUS' },
      malicious: { bg: 'bg-red-500', text: 'text-white', label: 'MALICIOUS' },
      unknown: { bg: 'bg-gray-500', text: 'text-white', label: 'UNKNOWN' },
    };
    return badges[threatLevel?.toLowerCase()] || badges.unknown;
  };

  const handleReanalyze = async () => {
    if (!onReanalyze || loading) return;
    setLoading(true);
    await onReanalyze(platform, input);
    setLoading(false);
  };

  // Rate limits are now dynamically fetched - removed hardcoded values
  const getRateLimitInfo = () => {
    // Return null - rate limits are shown on dedicated page
    return null;
  };

  const rateLimitInfo = getRateLimitInfo();

  // Get key fields to display (collapsed view)
  const getKeyFields = () => {
    const fields = [];
    
    if (data.status === 'error') {
      return [{ label: 'Error', value: data.error }];
    }

    // Add common fields based on platform
    // Handle nested detections object from ProxyCheck
    if (data.detections && typeof data.detections === 'object') {
      const det = data.detections;
      if (det.proxy !== undefined) fields.push({ label: 'Proxy', value: det.proxy ? 'Yes' : 'No' });
      if (det.vpn !== undefined) fields.push({ label: 'VPN', value: det.vpn ? 'Yes' : 'No' });
      if (det.risk !== undefined) fields.push({ label: 'Risk Score', value: det.risk });
    } else if (data.detections && typeof data.detections === 'string') {
      fields.push({ label: 'Detections', value: data.detections });
    }
    
    if (data.abuse_score) fields.push({ label: 'Abuse Score', value: data.abuse_score });
    if (data.risk_score) fields.push({ label: 'Risk Score', value: data.risk_score });
    if (data.threat_score) fields.push({ label: 'Threat Score', value: data.threat_score });
    if (data.pulse_count !== undefined) fields.push({ label: 'Threat Pulses', value: data.pulse_count });
    if (data.detection_ratio) fields.push({ label: 'Detection Ratio', value: data.detection_ratio });
    if (data.verdict) fields.push({ label: 'Verdict', value: data.verdict });
    
    // Handle nested location object
    if (data.location && typeof data.location === 'object') {
      if (data.location.country) fields.push({ label: 'Country', value: data.location.country });
    } else if (data.country) {
      fields.push({ label: 'Country', value: data.country });
    }
    
    if (data.total_reports !== undefined) fields.push({ label: 'Reports', value: data.total_reports });

    return fields.slice(0, 3); // Show max 3 key fields when collapsed
  };

  // Get all fields for expanded view
  const getAllFields = () => {
    if (data.status === 'error') {
      return [{ label: 'Error', value: data.error }];
    }

    const fields = [];
    const excludeKeys = ['status', 'threat_level', 'timestamp', 'response_time', 'report_link', 'note', 'reanalyzed_at'];

    const formatValue = (value) => {
      if (typeof value === 'object' && value !== null) {
        // Handle nested objects
        return JSON.stringify(value, null, 2);
      }
      return String(value);
    };

    Object.entries(data).forEach(([key, value]) => {
      if (!excludeKeys.includes(key) && value !== null && value !== undefined && value !== 'N/A') {
        const label = key
          .replace(/_/g, ' ')
          .split(' ')
          .map(word => word.charAt(0).toUpperCase() + word.slice(1))
          .join(' ');
        
        // For nested objects, expand them
        if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
          Object.entries(value).forEach(([nestedKey, nestedValue]) => {
            if (nestedValue !== null && nestedValue !== undefined) {
              const nestedLabel = `${label} - ${nestedKey.replace(/_/g, ' ').split(' ').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ')}`;
              fields.push({ label: nestedLabel, value: formatValue(nestedValue) });
            }
          });
        } else {
          fields.push({ label, value: formatValue(value) });
        }
      }
    });

    return fields;
  };

  const keyFields = getKeyFields();
  const allFields = getAllFields();

  const threatBadge = getThreatBadge(data.threat_level);

  return (
    <div className="bg-dark-bg border border-dark-border rounded-lg overflow-hidden">
      {/* Header */}
      <div className={`p-4 border-b border-dark-border ${
        data.status === 'error' ? 'bg-accent-red/10' : ''
      }`}>
        <div className="flex items-center justify-between mb-2">
          <div className="flex items-center gap-3">
            <ThreatIndicator level={data.threat_level} />
            <h3 className="font-bold text-lg">{platformNames[platform] || platform}</h3>
          </div>
          <div className="flex items-center gap-2">
            {/* Colored Threat Badge - Always show unless error */}
            {data.status === 'error' ? (
              <span className="bg-red-500 text-white px-3 py-1 rounded-full text-xs font-bold">ERROR</span>
            ) : (
              <span className={`${threatBadge.bg} ${threatBadge.text} px-3 py-1 rounded-full text-xs font-bold shadow-md`}>
                {threatBadge.label}
              </span>
            )}
          </div>
        </div>
        
        {/* Timestamps and Re-analyze Button */}
        <div className="flex items-center justify-between text-xs text-dark-muted">
          <div className="flex flex-col gap-1">
            {data.timestamp && (
              <span>Analyzed: {new Date(data.timestamp).toLocaleString()}</span>
            )}
            {data.reanalyzed_at && (
              <span className="text-accent-blue">Re-analyzed by user: {new Date(data.reanalyzed_at).toLocaleString()}</span>
            )}
          </div>
          {platform === 'virustotal' && data.status !== 'error' && (
            <button
              onClick={handleReanalyze}
              disabled={loading}
              className="px-3 py-1 bg-accent-blue hover:bg-blue-600 disabled:bg-gray-600 text-white rounded text-xs font-medium transition-colors flex items-center gap-1"
            >
              {loading ? (
                <>
                  <svg className="animate-spin h-3 w-3" viewBox="0 0 24 24">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"></circle>
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                  </svg>
                  Analyzing...
                </>
              ) : (
                '🔄 Re-analyze'
              )}
            </button>
          )}
        </div>
      </div>

      {/* Key Fields (Always Visible) */}
      <div className="p-4 space-y-2">
        {keyFields.map((field, index) => (
          <div key={index} className="flex justify-between items-center">
            <span className="text-dark-muted text-sm">{field.label}:</span>
            <span className="font-medium text-sm font-mono">{field.value}</span>
          </div>
        ))}

        {/* Note field if exists */}
        {data.note && (
          <div className="mt-2 p-2 bg-dark-card rounded text-xs text-dark-muted">
            ℹ️ {data.note}
          </div>
        )}
      </div>

      {/* Expand/Collapse Button */}
      {allFields.length > keyFields.length && (
        <button
          onClick={() => setExpanded(!expanded)}
          className="w-full p-3 bg-dark-card hover:bg-dark-border transition-colors flex items-center justify-center gap-2 text-sm text-accent-blue"
        >
          {expanded ? (
            <>
              <FaChevronUp /> Show Less
            </>
          ) : (
            <>
              <FaChevronDown /> Show More Details
            </>
          )}
        </button>
      )}

      {/* Expanded Fields */}
      {expanded && (
        <div className="p-4 border-t border-dark-border space-y-2 bg-dark-card">
          {allFields.slice(keyFields.length).map((field, index) => (
            <div key={index} className="flex justify-between items-start">
              <span className="text-dark-muted text-sm">{field.label}:</span>
              <span className="font-medium text-sm font-mono text-right max-w-xs break-words">
                {field.value}
              </span>
            </div>
          ))}
        </div>
      )}

      {/* Report Link */}
      {data.report_link && (
        <div className="p-3 bg-dark-card border-t border-dark-border">
          <a
            href={data.report_link}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center justify-center gap-2 text-accent-blue hover:text-blue-400 text-sm transition-colors"
          >
            <FaExternalLinkAlt />
            View Full Report
          </a>
        </div>
      )}
    </div>
  );
};

export default ResultCard;
