import axios from 'axios';

// This points to your Flask server!
const BASE_URL = 'http://127.0.0.1:5000/api';

const api = axios.create({
  baseURL: BASE_URL,
});

// Automatically attach the login token if the user is logged in
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('access_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export const authAPI = {
  login: (email, password) => api.post('/auth/login', { email, password }),
  register: (email, password) => api.post('/auth/register', { email, password }),
};

export const scansAPI = {
  getScans: () => api.get('/scans/'),
  // The fix: We removed the strict headers here!
  uploadAPK: (formData) => api.post('/scans/upload', formData),
  getScan: (scanId) => api.get(`/scans/${scanId}`)
};