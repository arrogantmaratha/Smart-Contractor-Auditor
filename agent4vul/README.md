# Agent4Vul: Multimodal LLM Agents for Smart Contract Vulnerability Detection

Agent4Vul is an advanced framework that uses multimodal LLM-based agents and deep learning models to detect vulnerabilities in smart contracts, focusing on:
1. Signature replay attacks
2. Transaction ordering dependencies
3. Improper access control
4. Timestamp dependency
5. Novel vulnerability patterns (using ML-based anomaly detection)

## Project Structure

```
agent4vul/
├── backend/             # FastAPI backend
│   ├── app/             # Application code
│   │   ├── agents/      # Agent implementations
│   │   ├── core/        # Core functionality
│   │   ├── database/    # Database models and connection
│   │   ├── ml/          # Machine learning models
│   │   ├── models/      # Pydantic models
│   │   └── routes.py    # API endpoints
│   ├── main.py          # Entry point
│   └── requirements.txt # Dependencies
├── run_local.py         # Script to run locally
└── frontend/            # React frontend
    ├── public/          # Static files
    ├── src/             # Source code
    │   ├── components/  # Reusable components
    │   ├── pages/       # Page components
    │   └── services/    # API services
    └── package.json     # Dependencies
```

## Quick Start

### One-Click Setup

```bash
python run_local.py
```

This script will automatically:
- Install all backend and frontend dependencies
- Start the backend server at http://localhost:8000
- Start the frontend server at http://localhost:3000
- Open the application in your browser

### Manual Setup

#### Backend Setup

```bash
cd backend
pip install -r requirements.txt
python -m uvicorn main:app --reload
```

The API will be available at http://localhost:8000

#### Frontend Setup

```bash
cd frontend
npm install
npm start
```

The frontend will be available at http://localhost:3000

## Advanced ML Features

Agent4Vul includes cutting-edge machine learning capabilities:

1. **RoBERTa-based Vulnerability Classification**: Transformer model fine-tuned for smart contract vulnerability detection
2. **Anomaly Detection**: Isolation Forest algorithm to detect novel vulnerability patterns
3. **Code Embeddings**: Deep representation learning for smart contract code
4. **Ensemble Learning**: Combines traditional rule-based detection with ML predictions

## Deployment on Vercel

### Backend Deployment

1. Push the code to GitHub
2. Create a new project on Vercel
3. Import the repository
4. Set the root directory to `backend`
5. Set the build command to `pip install -r requirements.txt`
6. Add environment variables including `ML_ENABLED=true`
7. Deploy

### Frontend Deployment

1. Push the code to GitHub
2. Create a new project on Vercel
3. Import the repository
4. Set the root directory to `frontend`
5. Set the environment variables:
   - `REACT_APP_API_URL` to your backend URL
   - `REACT_APP_ML_ENABLED=true`
6. Deploy

## Features

- **Multimodal Agent Framework**: Combines multiple specialized agents for superior vulnerability detection
- **Ensemble Coordination**: Uses weighted voting, stacking, and adaptive selection for improved accuracy
- **Modern UI**: Intuitive dashboard for contract analysis and vulnerability reporting
- **Real-time Updates**: WebSocket integration for live analysis updates

## Core Agents

1. **Commentator Agent**: Uses 5 FPSL strategies to analyze smart contract code
2. **Vectorizer Agent**: Converts code into vector embeddings for pattern matching
3. **CFG Extractor Agent**: Analyzes control flow graphs to detect vulnerabilities

## License

This project is open source and available under the MIT License.