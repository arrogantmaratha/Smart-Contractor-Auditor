import React from 'react';
import { Box, Typography, Paper, Grid, Chip, Divider, Card, CardContent, Alert, CircularProgress } from '@mui/material';
import { useParams } from 'react-router-dom';
import SyntaxHighlighter from 'react-syntax-highlighter';
import { atomOneDark } from 'react-syntax-highlighter/dist/esm/styles/hljs';
import { useEffect, useState } from 'react';
import { getAnalysisResult, AnalysisResult, Vulnerability } from '../api';

const mockContract = `
pragma solidity ^0.8.0;

contract VulnerableContract {
    address public owner;
    uint256 public lastActionTime;
    
    constructor() {
        owner = msg.sender;
        lastActionTime = block.timestamp;
    }
    
    function transferOwnership(address newOwner) public {
        require(msg.sender == owner);
        owner = newOwner;
    }
    
    function executeAction() public {
        require(block.timestamp > lastActionTime + 1 days);
        lastActionTime = block.timestamp;
        // Action logic
    }
}
`;

const mockVulnerabilities: Vulnerability[] = [
  {
    id: 1,
    type: 'Improper Access Control',
    severity: 'High',
    description: 'The transferOwnership function lacks a zero-address check, allowing ownership to be transferred to address(0).',
    location: 'transferOwnership(address)',
    lineNumbers: '9-12',
    agentConfidence: {
      commentator: 0.92,
      vectorizer: 0.85,
      cfgExtractor: 0.89
    }
  },
  {
    id: 2,
    type: 'Timestamp Dependency',
    severity: 'Medium',
    description: 'The executeAction function relies on block.timestamp for time-based logic, which can be manipulated by miners within certain bounds.',
    location: 'executeAction()',
    lineNumbers: '14-18',
    agentConfidence: {
      commentator: 0.78,
      vectorizer: 0.82,
      cfgExtractor: 0.75
    }
  }
];

const Analysis: React.FC = () => {
  const { id } = useParams();
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  
  useEffect(() => {
    const fetchAnalysis = async () => {
      if (!id) return;
      
      try {
        setLoading(true);
        const result = await getAnalysisResult(id);
        setAnalysis(result);
        setError(null);
      } catch (err) {
        console.error('Error fetching analysis:', err);
        setError('Failed to load analysis results');
      } finally {
        setLoading(false);
      }
    };
    
    fetchAnalysis();
  }, [id]);
  
  if (loading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '80vh' }}>
        <CircularProgress />
      </Box>
    );
  }
  
  if (error) {
    return (
      <Box>
        <Alert severity="error">{error}</Alert>
      </Box>
    );
  }
  
  return (
    <Box>
      <Typography variant="h4" gutterBottom>
        Analysis Results
      </Typography>
      <Typography variant="subtitle1" color="text.secondary" gutterBottom>
        Contract ID: {id}
      </Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={7}>
          <Paper elevation={3} sx={{ p: 2, mb: 3 }}>
            <Typography variant="h6" gutterBottom>
              Contract Code
            </Typography>
            <SyntaxHighlighter 
              language="solidity" 
              style={atomOneDark}
              showLineNumbers
              wrapLines
            >
              {typeof analysis?.contract === 'string' ? analysis.contract : (analysis?.contract as unknown as { code?: string })?.code || mockContract}
            </SyntaxHighlighter>
          </Paper>
        </Grid>
        
        <Grid item xs={12} md={5}>
          <Paper elevation={3} sx={{ p: 2, mb: 3 }}>
            <Typography variant="h6" gutterBottom>
              Vulnerability Summary
            </Typography>
            
            <Box sx={{ display: 'flex', gap: 1, mb: 2 }}>
              <Chip label={`High: ${(analysis?.vulnerabilities?.filter(v => v.severity === 'High').length) || 0}`} color="error" />
              <Chip label={`Medium: ${(analysis?.vulnerabilities?.filter(v => v.severity === 'Medium').length) || 0}`} color="warning" />
              <Chip label={`Low: ${(analysis?.vulnerabilities?.filter(v => v.severity === 'Low').length) || 0}`} color="success" />
            </Box>
            
            <Alert severity="info" sx={{ mb: 2 }}>
              Analysis completed using ensemble of 3 agents
            </Alert>
            
            {(analysis?.vulnerabilities || mockVulnerabilities).map((vuln) => (
              <Card key={vuln.id} sx={{ mb: 2 }}>
                <CardContent>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
                    <Typography variant="h6">{vuln.type}</Typography>
                    <Chip 
                      label={vuln.severity} 
                      color={vuln.severity === 'High' ? 'error' : vuln.severity === 'Medium' ? 'warning' : 'success'} 
                      size="small" 
                    />
                  </Box>
                  
                  <Typography variant="body2" color="text.secondary" gutterBottom>
                    Location: {vuln.location} (Lines {vuln.lineNumbers})
                  </Typography>
                  
                  <Typography variant="body2" paragraph>
                    {vuln.description}
                  </Typography>
                  
                  <Divider sx={{ my: 1 }} />
                  
                  <Typography variant="subtitle2">Agent Confidence:</Typography>
                  <Box sx={{ display: 'flex', gap: 1, mt: 1 }}>
                    <Chip label={`Commentator: ${(vuln.agentConfidence.commentator * 100).toFixed(0)}%`} size="small" />
                    <Chip label={`Vectorizer: ${(vuln.agentConfidence.vectorizer * 100).toFixed(0)}%`} size="small" />
                    <Chip label={`CFG: ${(vuln.agentConfidence.cfgExtractor * 100).toFixed(0)}%`} size="small" />
                  </Box>
                </CardContent>
              </Card>
            ))}
          </Paper>
        </Grid>
      </Grid>
    </Box>
  );
};

export default Analysis;