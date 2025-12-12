import React, { useState, useEffect } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { FaArrowLeft, FaSearch, FaKeyboard, FaFileUpload } from 'react-icons/fa';
import { analyzeInputs } from '../services/api';
import LoadingScreen from './LoadingScreen';
import FileUpload from './FileUpload';
import IPCounter from './IPCounter';
import RateLimitDashboard from './RateLimitDashboard';

const InputForm = () => {
  const { type } = useParams();
  const navigate = useNavigate();
  const [inputMethod, setInputMethod] = useState('manual');
  const [inputMode, setInputMode] = useState('single');
  const [inputValue, setInputValue] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [ipCount, setIpCount] = useState(0);
  const [showRateLimits, setShowRateLimits] = useState(false);

  const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

  const typeLabels = {
    ip: 'IP Address',
    hash: 'File Hash',
    domain: 'Domain',
    url: 'URL',
  };

  const placeholders = {
    ip: 'e.g., 1.1.1.1 or 1.1.1.1, 8.8.8.8, 1.0.0.1',
    hash: 'e.g., 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    domain: 'e.g., example.com or example.com, google.com, github.com',
    url: 'e.g., https://example.com or https://example.com, https://google.com',
  };

  useEffect(() => {
    if (type === 'ip' && inputValue) {
      const inputs = inputValue.split(',').map((v) => v.trim()).filter((v) => v);
      setIpCount(inputs.length);
    } else {
      setIpCount(0);
    }
  }, [inputValue, type]);

  const handleFileIPsExtracted = (ips) => {
    setInputValue(ips.join(', '));
    setIpCount(ips.length);
  };

  const validateInput = (value) => {
    if (!value.trim()) {
      return 'Input cannot be empty';
    }

    const inputs = value.split(',').map((v) => v.trim()).filter((v) => v);

    if (type === 'ip' && inputs.length > 50) {
      return `Maximum 50 IPs allowed. You entered ${inputs.length} IPs.`;
    }

    if (type === 'ip') {
      const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
      const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^([0-9a-fA-F]{1,4}:){1,7}:$|^([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$/;
      
      for (const ip of inputs) {
        if (!ipv4Regex.test(ip) && !ipv6Regex.test(ip) && !ip.includes('::')) {
          return `Invalid IP address format: ${ip}`;
        }
      }
    } else if (type === 'hash') {
      const hashRegex = /^[a-fA-F0-9]{32,64}$/;
      for (const hash of inputs) {
        if (!hashRegex.test(hash)) {
          return `Invalid hash format: ${hash}`;
        }
      }
    } else if (type === 'domain') {
      const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
      for (const domain of inputs) {
        if (!domainRegex.test(domain)) {
          return `Invalid domain: ${domain}`;
        }
      }
    } else if (type === 'url') {
      try {
        for (const urlInput of inputs) {
          new URL(urlInput);
        }
      } catch {
        return 'Invalid URL format';
      }
    }

    return null;
  };

  const handleAnalyze = async () => {
    setError('');

    const validationError = validateInput(inputValue);
    if (validationError) {
      setError(validationError);
      return;
    }

    setLoading(true);

    try {
      const inputs = inputValue
        .split(',')
        .map((v) => v.trim())
        .filter((v) => v);

      const results = await analyzeInputs(type, inputs);
      navigate(`/results/${type}`, { state: { results, inputs } });
    } catch (err) {
      setError(err.message || 'Failed to analyze. Please try again.');
      setLoading(false);
    }
  };

  if (loading) {
    return <LoadingScreen type={type} />;
  }

  return (
    <div className="min-h-screen flex flex-col p-8">
      <div className="flex items-center justify-between mb-8">
        <div className="flex items-center">
          <button
            onClick={() => navigate('/')}
            className="flex items-center text-accent-blue hover:text-blue-400 transition-colors"
          >
            <FaArrowLeft className="mr-2" />
            Back
          </button>
          <h1 className="text-3xl font-bold ml-8">{typeLabels[type]} Analysis</h1>
        </div>
        {type === 'ip' && (
          <button
            onClick={() => setShowRateLimits(!showRateLimits)}
            className="text-sm text-accent-blue hover:text-blue-400 transition-colors"
          >
            {showRateLimits ? 'Hide' : 'Show'} Rate Limits
          </button>
        )}
      </div>

      {type === 'ip' && showRateLimits && (
        <div className="max-w-7xl w-full mx-auto mb-6">
          <RateLimitDashboard apiUrl={API_URL} />
        </div>
      )}

      <div className="max-w-4xl w-full mx-auto">
        <div className="bg-dark-card border border-dark-border rounded-xl p-8">
          <div className="mb-6">
            <label className="block text-lg font-semibold mb-3">Input Method</label>
            <div className="flex gap-4">
              <button
                onClick={() => setInputMethod('manual')}
                className={`flex items-center gap-2 px-6 py-3 rounded-lg font-medium transition-all ${
                  inputMethod === 'manual'
                    ? 'bg-accent-blue text-white'
                    : 'bg-dark-bg text-dark-muted hover:bg-dark-border'
                }`}
              >
                <FaKeyboard />
                Manual Entry
              </button>
              <button
                onClick={() => setInputMethod('upload')}
                className={`flex items-center gap-2 px-6 py-3 rounded-lg font-medium transition-all ${
                  inputMethod === 'upload'
                    ? 'bg-accent-blue text-white'
                    : 'bg-dark-bg text-dark-muted hover:bg-dark-border'
                }`}
              >
                <FaFileUpload />
                Upload File
              </button>
            </div>
          </div>

          {inputMethod === 'upload' && type === 'ip' && (
            <div className="mb-6">
              <FileUpload onIPsExtracted={handleFileIPsExtracted} apiUrl={API_URL} />
            </div>
          )}

          {inputMethod === 'manual' && (
            <div className="mb-6">
              <label className="block text-lg font-semibold mb-3">Input Type</label>
              <div className="flex gap-4">
                <button
                  onClick={() => setInputMode('single')}
                  className={`px-6 py-3 rounded-lg font-medium transition-all ${
                    inputMode === 'single'
                      ? 'bg-accent-blue text-white'
                      : 'bg-dark-bg text-dark-muted hover:bg-dark-border'
                  }`}
                >
                  Single
                </button>
                <button
                  onClick={() => setInputMode('multiple')}
                  className={`px-6 py-3 rounded-lg font-medium transition-all ${
                    inputMode === 'multiple'
                      ? 'bg-accent-blue text-white'
                      : 'bg-dark-bg text-dark-muted hover:bg-dark-border'
                  }`}
                >
                  Multiple (comma-separated)
                </button>
              </div>
            </div>
          )}

          {type === 'ip' && inputValue && (
            <div className="mb-6">
              <IPCounter count={ipCount} limit={50} />
            </div>
          )}

          <div className="mb-6">
            <div className="flex items-center justify-between mb-3">
              <label className="text-lg font-semibold">
                Enter {typeLabels[type]}
                {inputMethod === 'manual' && inputMode === 'multiple' && ' (comma-separated)'}
              </label>
              {type === 'ip' && (
                <span className={`text-sm ${ipCount > 50 ? 'text-accent-red' : 'text-dark-muted'}`}>
                  {ipCount}/50 IPs
                </span>
              )}
            </div>
            <textarea
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              placeholder={placeholders[type]}
              rows={inputMode === 'multiple' || inputMethod === 'upload' ? 8 : 3}
              className="w-full bg-dark-bg border border-dark-border rounded-lg p-4 text-dark-text placeholder-dark-muted focus:outline-none focus:border-accent-blue focus:ring-2 focus:ring-accent-blue/20 font-mono text-sm resize-y min-h-[120px] max-h-[500px] overflow-y-auto"
            />
            {error && (
              <p className="mt-2 text-accent-red text-sm">{error}</p>
            )}
            {type === 'ip' && (
              <p className="mt-2 text-xs text-dark-muted">
                Supports both IPv4 (e.g., 192.168.1.1) and IPv6 (e.g., 2001:db8::1) formats
              </p>
            )}
          </div>

          <button
            onClick={handleAnalyze}
            disabled={!inputValue.trim() || (type === 'ip' && ipCount > 50)}
            className="w-full bg-accent-blue hover:bg-blue-600 text-white font-bold py-4 px-8 rounded-lg transition-all transform hover:scale-105 disabled:opacity-50 disabled:cursor-not-allowed disabled:hover:scale-100 flex items-center justify-center gap-2"
          >
            <FaSearch />
            Analyze {type === 'ip' && ipCount > 0 ? `${ipCount} IPs` : 'Now'}
          </button>
          
          {type === 'ip' && ipCount > 50 && (
            <p className="mt-3 text-center text-accent-red text-sm">
              Please reduce to 50 IPs or fewer to proceed
            </p>
          )}
        </div>

        <div className="mt-6 bg-dark-card border border-dark-border rounded-lg p-6">
          <h3 className="font-semibold mb-2">Platforms Checked:</h3>
          <p className="text-dark-muted text-sm">
            {type === 'ip' && 'VirusTotal, AbuseIPDB, IBM XForce, Cisco Talos, IP Void, MXToolbox, AlienVault OTX, Shodan'}
            {type === 'hash' && 'VirusTotal, Hybrid Analysis, FileScan.IO'}
            {type === 'domain' && 'VirusTotal, MXToolbox, Cisco Talos, URLVoid'}
            {type === 'url' && 'VirusTotal, URLVoid, Browserling Sandbox, URLScan.io'}
          </p>
        </div>
      </div>
    </div>
  );
};

export default InputForm;
