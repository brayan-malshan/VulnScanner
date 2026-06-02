import React, { useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { scansAPI } from '../api/vulnscanner'; // Imports our API link

export default function Dashboard() {
  const navigate = useNavigate();
  // State to track if we are currently uploading
  const [isUploading, setIsUploading] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');
  
  // A reference to hide the ugly default file input and use our custom button instead
  const fileInputRef = useRef(null);

  const handleLogout = () => {
    localStorage.removeItem('access_token');
    navigate('/');
  };

  // Triggers when you click "+ New Scan"
  const handleScanClick = () => {
    fileInputRef.current.click();
  };

  // Triggers after you select a file from your computer
  const handleFileChange = async (event) => {
    const file = event.target.files[0];
    if (!file) return;

    setIsUploading(true);
    setStatusMessage(`Uploading ${file.name}...`);

    // Package the file securely to send over the network
    const formData = new FormData();
    formData.append('file', file);

    try {
      // Send to Python backend!
      const response = await scansAPI.uploadAPK(formData);
      setStatusMessage('Upload successful! Scan queued.');
      // NOTE: In the next step, we will fetch the new scan data here!
    } catch (error) {
      console.error(error);
      setStatusMessage('Upload failed. Check the Python terminal for errors.');
    } finally {
      setIsUploading(false);
      // Reset the input so you can upload the same file again if needed
      event.target.value = null; 
    }
  };

  return (
    <div style={{ padding: '40px', maxWidth: '1200px', margin: '0 auto' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '40px' }}>
        <h1 style={{ color: '#7c3aed', margin: 0 }}>VulnScanner Dashboard</h1>
        <button 
          onClick={handleLogout}
          style={{ padding: '10px 20px', background: 'transparent', color: '#ef4444', border: '1px solid #ef4444', borderRadius: '5px', cursor: 'pointer' }}>
          Logout
        </button>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '20px', marginBottom: '40px' }}>
        {/* Stat Cards */}
        <div style={{ background: '#1a1a2e', padding: '20px', borderRadius: '8px', borderLeft: '4px solid #dc2626' }}>
          <h3 style={{ color: '#dc2626', margin: '0 0 10px 0' }}>Critical Risk</h3>
          <p style={{ fontSize: '24px', margin: 0, fontWeight: 'bold' }}>0</p>
        </div>
        <div style={{ background: '#1a1a2e', padding: '20px', borderRadius: '8px', borderLeft: '4px solid #ea580c' }}>
          <h3 style={{ color: '#ea580c', margin: '0 0 10px 0' }}>High Risk</h3>
          <p style={{ fontSize: '24px', margin: 0, fontWeight: 'bold' }}>0</p>
        </div>
        <div style={{ background: '#1a1a2e', padding: '20px', borderRadius: '8px', borderLeft: '4px solid #d97706' }}>
          <h3 style={{ color: '#d97706', margin: '0 0 10px 0' }}>Medium Risk</h3>
          <p style={{ fontSize: '24px', margin: 0, fontWeight: 'bold' }}>0</p>
        </div>
        <div style={{ background: '#1a1a2e', padding: '20px', borderRadius: '8px', borderLeft: '4px solid #2563eb' }}>
          <h3 style={{ color: '#2563eb', margin: '0 0 10px 0' }}>Low Risk</h3>
          <p style={{ fontSize: '24px', margin: 0, fontWeight: 'bold' }}>0</p>
        </div>
      </div>

      <div style={{ background: '#1a1a2e', padding: '40px', borderRadius: '8px', textAlign: 'center' }}>
        <h2 style={{ color: '#9ca3af' }}>Ready to Scan</h2>
        <p style={{ color: '#6b7280', marginBottom: '20px' }}>Upload an APK file to begin analyzing vulnerabilities.</p>
        
        {/* Hidden File Input */}
        <input 
          type="file" 
          accept=".apk" 
          ref={fileInputRef} 
          style={{ display: 'none' }} 
          onChange={handleFileChange}
        />

        <button 
          onClick={handleScanClick}
          disabled={isUploading}
          style={{ padding: '12px 24px', background: isUploading ? '#4c1d95' : '#7c3aed', color: 'white', border: 'none', borderRadius: '5px', cursor: isUploading ? 'wait' : 'pointer', fontSize: '16px' }}>
          {isUploading ? 'Uploading...' : '+ New Scan'}
        </button>

        {/* Status Message Display */}
        {statusMessage && <p style={{ marginTop: '20px', color: statusMessage.includes('failed') ? '#ef4444' : '#10b981' }}>{statusMessage}</p>}
      </div>
    </div>
  );
}