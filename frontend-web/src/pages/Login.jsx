import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { authAPI } from '../api/vulnscanner';

export default function Login() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [message, setMessage] = useState('');
  const navigate = useNavigate();

  const handleLogin = async (e) => {
    e.preventDefault();
    try {
      const response = await authAPI.login(email, password);
      localStorage.setItem('access_token', response.data.access_token);
      navigate('/dashboard');
    } catch (err) {
      setMessage('Invalid email or password');
    }
  };

  const handleRegister = async (e) => {
    e.preventDefault();
    try {
      await authAPI.register(email, password);
      setMessage('Registration successful! You can now click Login.');
    } catch (err) {
      setMessage('Registration failed. Email might already exist.');
    }
  };

  return (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh' }}>
      <div style={{ background: '#1a1a2e', padding: '40px', borderRadius: '12px', width: '300px' }}>
        <h1 style={{ color: '#7c3aed', textAlign: 'center' }}>VulnScanner</h1>
        <form style={{ display: 'flex', flexDirection: 'column', gap: '15px' }}>
          <input 
            type="email" 
            placeholder="Email" 
            value={email} 
            onChange={(e) => setEmail(e.target.value)} 
            style={{ padding: '10px', borderRadius: '5px', border: 'none', color: 'black' }}
          />
          <input 
            type="password" 
            placeholder="Password" 
            value={password} 
            onChange={(e) => setPassword(e.target.value)} 
            style={{ padding: '10px', borderRadius: '5px', border: 'none', color: 'black' }}
          />
          
          {/* We now have a side-by-side Login and Register button! */}
          <div style={{ display: 'flex', gap: '10px' }}>
            <button onClick={handleLogin} style={{ flex: 1, padding: '10px', background: '#7c3aed', color: 'white', border: 'none', borderRadius: '5px', cursor: 'pointer' }}>
              Login
            </button>
            <button onClick={handleRegister} style={{ flex: 1, padding: '10px', background: 'transparent', color: '#7c3aed', border: '1px solid #7c3aed', borderRadius: '5px', cursor: 'pointer' }}>
              Register
            </button>
          </div>
        </form>
        {message && <p style={{ textAlign: 'center', marginTop: '20px', color: '#9ca3af' }}>{message}</p>}
      </div>
    </div>
  );
}