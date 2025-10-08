// @ts-ignore
import axios from 'axios';

const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000/api';

const api = axios.create({
  baseURL: API_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

export interface ContractAnalysisRequest {
  code: string;
  name?: string;
}

export interface AnalysisResult {
  id: string;
  status: 'pending' | 'processing' | 'completed' | 'failed';
  vulnerabilities: Vulnerability[];
  created_at: string;
}

export interface Vulnerability {
  id: string;
  type: string;
  severity: 'High' | 'Medium' | 'Low';
  description: string;
  location: string;
  line_numbers: string;
  agent_confidence: {
    commentator: number;
    vectorizer: number;
    cfg_extractor: number;
  };
}

export const analyzeContract = async (data: ContractAnalysisRequest): Promise<string> => {
  const response = await api.post('/contracts/analyze', data);
  return response.data.analysis_id;
};

export const getAnalysisStatus = async (id: string): Promise<AnalysisResult> => {
  const response = await api.get(`/analysis/${id}/status`);
  return response.data;
};

export const getAnalysisResults = async (id: string): Promise<AnalysisResult> => {
  const response = await api.get(`/analysis/${id}/results`);
  return response.data;
};

export const submitFeedback = async (id: string, feedback: { accurate: boolean; comments: string }): Promise<void> => {
  await api.post(`/analysis/${id}/feedback`, feedback);
};

export default api;