import React, { useCallback, useState } from 'react';
import { useDropzone } from 'react-dropzone';
import { FaFileUpload, FaCheckCircle, FaTimesCircle, FaSpinner } from 'react-icons/fa';
import axios from 'axios';

const FileUpload = ({ onIPsExtracted, apiUrl }) => {
  const [uploading, setUploading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const onDrop = useCallback(async (acceptedFiles) => {
    if (acceptedFiles.length === 0) return;

    const file = acceptedFiles[0];
    setUploading(true);
    setError(null);
    setResult(null);

    try {
      const formData = new FormData();
      formData.append('file', file);

      const response = await axios.post(`${apiUrl}/api/upload-file`, formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });

      setResult(response.data);
      if (onIPsExtracted) {
        onIPsExtracted(response.data.extracted_ips);
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Error uploading file');
    } finally {
      setUploading(false);
    }
  }, [apiUrl, onIPsExtracted]);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: {
      'text/csv': ['.csv'],
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': ['.xlsx'],
      'application/vnd.ms-excel': ['.xls'],
      'text/plain': ['.txt'],
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document': ['.docx'],
    },
    multiple: false,
    maxSize: 10485760, // 10MB
  });

  return (
    <div className="space-y-4">
      {/* Dropzone */}
      <div
        {...getRootProps()}
        className={`
          border-2 border-dashed rounded-lg p-8 text-center cursor-pointer
          transition-all duration-300
          ${isDragActive ? 'border-accent-blue bg-accent-blue/10' : 'border-dark-border hover:border-accent-blue/50'}
          ${uploading ? 'opacity-50 cursor-not-allowed' : ''}
        `}
      >
        <input {...getInputProps()} disabled={uploading} />
        
        <div className="flex flex-col items-center gap-4">
          <FaFileUpload className={`text-5xl ${isDragActive ? 'text-accent-blue' : 'text-dark-muted'}`} />
          
          {uploading ? (
            <div className="flex items-center gap-2">
              <FaSpinner className="animate-spin text-accent-blue" />
              <span className="text-dark-text">Processing file...</span>
            </div>
          ) : (
            <>
              <div>
                <p className="text-lg font-semibold text-dark-text mb-1">
                  {isDragActive ? 'Drop file here' : 'Drag & drop file here'}
                </p>
                <p className="text-sm text-dark-muted">
                  or click to browse
                </p>
              </div>
              <div className="text-xs text-dark-muted">
                Supported: CSV, XLSX, XLS, TXT, DOCX (Max 10MB)
              </div>
            </>
          )}
        </div>
      </div>

      {/* Error Message */}
      {error && (
        <div className="bg-accent-red/10 border border-accent-red rounded-lg p-4 flex items-start gap-3">
          <FaTimesCircle className="text-accent-red text-xl flex-shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold text-accent-red">Upload Failed</p>
            <p className="text-sm text-dark-text">{error}</p>
          </div>
        </div>
      )}

      {/* Success Result */}
      {result && (
        <div className="bg-accent-green/10 border border-accent-green rounded-lg p-4">
          <div className="flex items-start gap-3 mb-3">
            <FaCheckCircle className="text-accent-green text-xl flex-shrink-0 mt-0.5" />
            <div className="flex-1">
              <p className="font-semibold text-accent-green">File Processed Successfully</p>
              <p className="text-sm text-dark-muted mt-1">{result.filename}</p>
            </div>
          </div>

          {/* Stats */}
          <div className="grid grid-cols-3 gap-4 mt-4 p-3 bg-dark-card rounded-lg">
            <div className="text-center">
              <p className="text-2xl font-bold text-accent-blue">{result.total_found}</p>
              <p className="text-xs text-dark-muted">Total Found</p>
            </div>
            <div className="text-center">
              <p className="text-2xl font-bold text-accent-green">{result.ipv4_count}</p>
              <p className="text-xs text-dark-muted">IPv4</p>
            </div>
            <div className="text-center">
              <p className="text-2xl font-bold text-accent-yellow">{result.ipv6_count}</p>
              <p className="text-xs text-dark-muted">IPv6</p>
            </div>
          </div>

          {result.limited_to_50 && (
            <div className="mt-3 p-2 bg-accent-yellow/10 border border-accent-yellow rounded text-sm text-dark-text">
              ⚠️ Limited to first 50 IPs (found {result.total_found} total)
            </div>
          )}

          <p className="text-sm text-dark-muted mt-3">
            ✓ {result.message}
          </p>
        </div>
      )}
    </div>
  );
};

export default FileUpload;
