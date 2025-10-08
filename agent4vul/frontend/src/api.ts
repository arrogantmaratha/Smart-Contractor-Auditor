// @ts-ignore
import axios from 'axios';

// 1. Fix for process.env: Ensure you have installed @types/node
const API_URL = (typeof process !== 'undefined' && process.env && process.env.REACT_APP_API_URL) || 'http://localhost:8000';

// Your existing interfaces
export interface AnalysisResult {
  id: string;
  status: 'pending' | 'completed' | 'failed';
  vulnerabilities: Vulnerability[];
  contract: string;
  timestamp: string;
}

export interface Vulnerability {
  id: number;
  type: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  description: string;
  location: string;
  lineNumbers: string;
  agentConfidence: {
    commentator: number;
    vectorizer: number;
    cfgExtractor: number;
  };
}

export interface FeedbackData {
  analysisId: string;
  rating: number;
  comments: string;
}

// 2. Define an interface for the successful analysis POST response
interface AnalyzeContractResponse {
  id: string;
}

// 3. API functions with proper error handling and typing
export const analyzeContract = async (contract: string): Promise<string> => {
  try {
    // Added generic type to axios.post for the expected response data structure
    const response = await axios.post<AnalyzeContractResponse>(`${API_URL}/analyze`, { contract });
    return response.data.id;
  } catch (error) {
    // Use axios's built-in type guard to safely handle the error
    if (axios.isAxiosError(error)) {
      // Server responded with a status code outside 2xx
      console.error('Analysis request failed:', (error as any).response?.data || (error as any).message);
      throw new Error(`Failed to analyze contract: ${(error as any).response?.statusText || (error as any).message}`);
    } else {
      // Something happened in setting up the request
      console.error('Unexpected error during analysis:', error);
      throw new Error('An unexpected error occurred');
    }
  }
};

export const getAnalysisResult = async (id: string): Promise<AnalysisResult> => {
  try {
    // Added generic type to axios.get for the expected response data structure
    const response = await axios.get<AnalysisResult>(`${API_URL}/analysis/${id}`);
    return response.data;
  } catch (error) {
    if (axios.isAxiosError(error)) {
      console.error('Fetch analysis failed:', (error as any).response?.data || (error as any).message);
      throw new Error(`Failed to fetch analysis result: ${(error as any).response?.statusText || (error as any).message}`);

    } else {
      console.error('Unexpected error fetching analysis:', error);
      throw new Error('An unexpected error occurred');
    }
  }
};

export const submitFeedback = async (data: FeedbackData): Promise<void> => {
  try {
    await axios.post(`${API_URL}/feedback`, data);
  } catch (error) {
    if (axios.isAxiosError(error)) {
      console.error('Submit feedback failed:', (error as any).response?.data || (error as any).message);
      throw new Error(`Failed to submit feedback: ${(error as any).response?.statusText || (error as any).message}`);
    } else {
      console.error('Unexpected error submitting feedback:', error);
      throw new Error('An unexpected error occurred');
    }
  }
};