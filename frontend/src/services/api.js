import axios from 'axios';

// Backend API URL - Update this when deploying
const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 120000, // 2 minutes timeout for analysis
});

/**
 * Analyze inputs (IPs, hashes, domains, or URLs)
 * @param {string} type - Type of analysis: 'ip', 'hash', 'domain', or 'url'
 * @param {Array<string>} inputs - Array of inputs to analyze
 * @returns {Promise<Array>} Analysis results
 */
export const analyzeInputs = async (type, inputs) => {
  try {
    const response = await api.post(`/api/analyze/${type}`, { inputs });
    return response.data;
  } catch (error) {
    if (error.response) {
      throw new Error(error.response.data.detail || 'Analysis failed');
    } else if (error.request) {
      throw new Error('Cannot connect to backend server. Make sure it is running.');
    } else {
      throw new Error('An unexpected error occurred');
    }
  }
};

/**
 * Check backend health
 * @returns {Promise<Object>} Health status
 */
export const checkHealth = async () => {
  try {
    const response = await api.get('/api/health');
    return response.data;
  } catch (error) {
    throw new Error('Backend is not responding');
  }
};

export default api;
