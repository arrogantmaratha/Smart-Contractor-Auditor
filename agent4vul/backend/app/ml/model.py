import torch
import torch.nn as nn
import torch.nn.functional as F
from transformers import RobertaModel, RobertaTokenizer
import numpy as np

class VulnerabilityClassifier(nn.Module):
    def __init__(self, num_classes=4):
        super(VulnerabilityClassifier, self).__init__()
        self.roberta = RobertaModel.from_pretrained('roberta-base')
        self.dropout = nn.Dropout(0.1)
        self.fc = nn.Linear(768, num_classes)
        
    def forward(self, input_ids, attention_mask):
        outputs = self.roberta(input_ids=input_ids, attention_mask=attention_mask)
        pooled_output = outputs.pooler_output
        x = self.dropout(pooled_output)
        logits = self.fc(x)
        return logits

class MultimodalVulnerabilityDetector:
    def __init__(self):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.tokenizer = RobertaTokenizer.from_pretrained('roberta-base')
        self.model = VulnerabilityClassifier()
        self.model.to(self.device)
        self.vulnerability_types = [
            "Signature Replay",
            "Transaction Ordering Dependency",
            "Improper Access Control",
            "Timestamp Dependency"
        ]
        
    def preprocess(self, code):
        tokens = self.tokenizer(
            code,
            padding='max_length',
            truncation=True,
            max_length=512,
            return_tensors='pt'
        )
        return tokens.to(self.device)
    
    def predict(self, code):
        self.model.eval()
        tokens = self.preprocess(code)
        
        with torch.no_grad():
            outputs = self.model(tokens['input_ids'], tokens['attention_mask'])
            probs = F.softmax(outputs, dim=1).cpu().numpy()[0]
        
        results = []
        for i, vuln_type in enumerate(self.vulnerability_types):
            if probs[i] > 0.5:  # Confidence threshold
                results.append({
                    "type": vuln_type,
                    "confidence": float(probs[i]),
                    "severity": self._get_severity(vuln_type, probs[i])
                })
        
        return results
    
    def _get_severity(self, vuln_type, confidence):
        if confidence > 0.8:
            return "High"
        elif confidence > 0.6:
            return "Medium"
        else:
            return "Low"

class CodeEmbeddingModel:
    def __init__(self):
        self.tokenizer = RobertaTokenizer.from_pretrained('roberta-base')
        self.model = RobertaModel.from_pretrained('roberta-base')
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model.to(self.device)
    
    def get_embeddings(self, code):
        tokens = self.tokenizer(
            code,
            padding='max_length',
            truncation=True,
            max_length=512,
            return_tensors='pt'
        ).to(self.device)
        
        with torch.no_grad():
            outputs = self.model(**tokens)
            embeddings = outputs.last_hidden_state.mean(dim=1).cpu().numpy()
        
        return embeddings[0]

# Singleton instances
code_embedding_model = CodeEmbeddingModel()
vulnerability_detector = MultimodalVulnerabilityDetector()