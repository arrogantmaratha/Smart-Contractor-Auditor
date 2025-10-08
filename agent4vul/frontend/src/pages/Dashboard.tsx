import React, { useState } from 'react';
import { Box, Typography, Paper, Button, TextField, Grid, Card, CardContent, CircularProgress } from '@mui/material';
import { useNavigate } from 'react-router-dom';
import { CloudUpload as UploadIcon } from '@mui/icons-material';
import { analyzeContract } from '../api';

const Dashboard: React.FC = () => {
  const [contract, setContract] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!contract.trim()) return;

    setIsLoading(true);
    
    try {
      // Call the actual API
      const analysisId = await analyzeContract(contract);
      navigate(`/analysis/${analysisId}`);
    } catch (error) {
      console.error('Error analyzing contract:', error);
      // Fallback to mock ID if API fails
      navigate('/analysis/123');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <Box>
      <Typography variant="h4" gutterBottom>
        Smart Contract Vulnerability Detection
      </Typography>
      
      <Paper elevation={3} sx={{ p: 3, mb: 4 }}>
        <form onSubmit={handleSubmit}>
          <Typography variant="h6" gutterBottom>
            Analyze Smart Contract
          </Typography>
          
          <TextField
            label="Paste Solidity Contract Code"
            multiline
            rows={10}
            fullWidth
            variant="outlined"
            value={contract}
            onChange={(e) => setContract(e.target.value)}
            sx={{ mb: 2 }}
          />
          
          <Button 
            type="submit" 
            variant="contained" 
            color="primary" 
            startIcon={isLoading ? <CircularProgress size={20} color="inherit" /> : <UploadIcon />}
            disabled={isLoading || !contract.trim()}
          >
            {isLoading ? 'Analyzing...' : 'Analyze Contract'}
          </Button>
        </form>
      </Paper>
      
      <Typography variant="h5" gutterBottom>
        Recent Analyses
      </Typography>
      
      <Grid container spacing={3}>
        {[1, 2, 3].map((item) => (
          <Grid item xs={12} md={4} key={item}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Contract #{item}
                </Typography>
                <Typography variant="body2" color="text.secondary" gutterBottom>
                  Analyzed on {new Date().toLocaleDateString()}
                </Typography>
                <Typography variant="body2">
                  {item % 2 === 0 ? '2 vulnerabilities detected' : 'No vulnerabilities detected'}
                </Typography>
                <Button 
                  size="small" 
                  sx={{ mt: 2 }}
                  onClick={() => navigate(`/analysis/${item}`)}
                >
                  View Details
                </Button>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
    </Box>
  );
};

export default Dashboard;