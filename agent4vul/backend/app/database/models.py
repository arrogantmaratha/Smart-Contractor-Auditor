from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, ForeignKey, Text, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
import datetime

Base = declarative_base()

class Contract(Base):
    """Model for storing smart contract information."""
    __tablename__ = "contracts"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    content = Column(Text, nullable=False)
    hash = Column(String(64), unique=True, index=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    
    # Relationships
    analyses = relationship("Analysis", back_populates="contract")
    
    def __repr__(self):
        return f"<Contract(id={self.id}, name={self.name})>"


class Analysis(Base):
    """Model for storing analysis information."""
    __tablename__ = "analyses"
    
    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String(64), unique=True, index=True)
    contract_id = Column(Integer, ForeignKey("contracts.id"))
    status = Column(String(20), default="pending")  # pending, running, completed, failed
    started_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    
    # Analysis configuration
    ensemble_strategy = Column(String(50), default="weighted_voting")
    
    # Analysis results
    total_vulnerabilities = Column(Integer, default=0)
    high_severity = Column(Integer, default=0)
    medium_severity = Column(Integer, default=0)
    low_severity = Column(Integer, default=0)
    
    # Relationships
    contract = relationship("Contract", back_populates="analyses")
    vulnerabilities = relationship("Vulnerability", back_populates="analysis")
    agent_results = relationship("AgentResult", back_populates="analysis")
    
    def __repr__(self):
        return f"<Analysis(id={self.id}, analysis_id={self.analysis_id}, status={self.status})>"


class Vulnerability(Base):
    """Model for storing vulnerability information."""
    __tablename__ = "vulnerabilities"
    
    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    type = Column(String(50), nullable=False)
    severity = Column(String(20), nullable=False)
    line_numbers = Column(JSON, nullable=True)
    description = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=False)
    confidence = Column(Float, nullable=False)
    
    # Relationships
    analysis = relationship("Analysis", back_populates="vulnerabilities")
    
    def __repr__(self):
        return f"<Vulnerability(id={self.id}, type={self.type}, severity={self.severity})>"


class AgentResult(Base):
    """Model for storing individual agent results."""
    __tablename__ = "agent_results"
    
    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    agent_name = Column(String(50), nullable=False)
    result = Column(JSON, nullable=False)
    explanation = Column(Text, nullable=True)
    confidence = Column(Float, nullable=True)
    processing_time = Column(Float, nullable=True)  # in seconds
    
    # Relationships
    analysis = relationship("Analysis", back_populates="agent_results")
    
    def __repr__(self):
        return f"<AgentResult(id={self.id}, agent_name={self.agent_name})>"


class Feedback(Base):
    """Model for storing user feedback on analysis results."""
    __tablename__ = "feedback"
    
    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id"), nullable=True)
    rating = Column(Integer, nullable=False)  # 1-5 rating
    comment = Column(Text, nullable=True)
    is_false_positive = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    
    def __repr__(self):
        return f"<Feedback(id={self.id}, rating={self.rating})>"


class Dataset(Base):
    """Model for storing training and evaluation datasets."""
    __tablename__ = "datasets"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    contract_count = Column(Integer, default=0)
    vulnerability_types = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    
    # Relationships
    contracts = relationship("DatasetContract", back_populates="dataset")
    
    def __repr__(self):
        return f"<Dataset(id={self.id}, name={self.name})>"


class DatasetContract(Base):
    """Model for storing contracts in datasets."""
    __tablename__ = "dataset_contracts"
    
    id = Column(Integer, primary_key=True, index=True)
    dataset_id = Column(Integer, ForeignKey("datasets.id"))
    contract_id = Column(Integer, ForeignKey("contracts.id"))
    has_vulnerabilities = Column(Boolean, default=False)
    vulnerability_types = Column(JSON, nullable=True)
    
    # Relationships
    dataset = relationship("Dataset", back_populates="contracts")
    
    def __repr__(self):
        return f"<DatasetContract(id={self.id}, dataset_id={self.dataset_id}, contract_id={self.contract_id})>"