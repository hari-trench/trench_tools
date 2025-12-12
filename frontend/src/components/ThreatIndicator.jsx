import React from 'react';
import { FaCheckCircle, FaExclamationTriangle, FaTimesCircle, FaQuestionCircle } from 'react-icons/fa';

const ThreatIndicator = ({ level }) => {
  const indicators = {
    clean: {
      icon: FaCheckCircle,
      color: 'text-accent-green',
      bg: 'bg-accent-green/10',
      label: 'Clean',
    },
    suspicious: {
      icon: FaExclamationTriangle,
      color: 'text-accent-yellow',
      bg: 'bg-accent-yellow/10',
      label: 'Suspicious',
    },
    malicious: {
      icon: FaTimesCircle,
      color: 'text-accent-red',
      bg: 'bg-accent-red/10',
      label: 'Malicious',
    },
    unknown: {
      icon: FaQuestionCircle,
      color: 'text-dark-muted',
      bg: 'bg-dark-border',
      label: 'Unknown',
    },
  };

  const indicator = indicators[level] || indicators.unknown;
  const Icon = indicator.icon;

  return (
    <div className={`flex items-center gap-2 px-3 py-1 rounded-full ${indicator.bg}`}>
      <Icon className={`${indicator.color} text-sm`} />
      <span className={`${indicator.color} text-xs font-semibold`}>
        {indicator.label}
      </span>
    </div>
  );
};

export default ThreatIndicator;
