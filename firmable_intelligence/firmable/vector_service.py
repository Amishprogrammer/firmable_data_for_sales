from typing import List, Optional, Dict, Any
import json
import os
import chromadb
from chromadb.utils import embedding_functions

class VectorService:
    """Handles embedding and retrieval using ChromaDB."""
    
    def __init__(self):
        self.db_path = os.getenv("CHROMA_DB_PATH", "./chroma_db")
        self.client = chromadb.PersistentClient(path=self.db_path)
        
        # Using default embedding function (all-MiniLM-L6-v2)
        # In production, you might switch to a specific Gemma-compatible embedding model
        self.embedding_fn = embedding_functions.DefaultEmbeddingFunction()
        
        # Collection for Rules and Contexts
        self.rules_collection = self.client.get_or_create_collection(
            name="learned_rules",
            embedding_function=self.embedding_fn
        )
        
        self.context_collection = self.client.get_or_create_collection(
            name="account_context",
            embedding_function=self.embedding_fn
        )

    def add_rule(self, rule_id: str, content: str, metadata: Dict[str, Any]):
        """Add a rule to the vector database."""
        self.rules_collection.add(
            ids=[rule_id],
            documents=[content],
            metadatas=[metadata]
        )

    def query_rules(self, query_text: str, n_results: int = 3) -> List[Dict[str, Any]]:
        """Retrieve similar rules for RAG input."""
        results = self.rules_collection.query(
            query_texts=[query_text],
            n_results=n_results
        )
        return results

    def add_context(self, account_id: str, content: str, metadata: Dict[str, Any]):
        """Add account context to the vector database."""
        self.context_collection.add(
            ids=[account_id],
            documents=[content],
            metadatas=[metadata]
        )

    def query_context(self, account_id: str, query_text: str, n_results: int = 3) -> List[Dict[str, Any]]:
        """Retrieve contextual history for an account."""
        # Filtering by account_id if needed, or just general similarity
        results = self.context_collection.query(
            query_texts=[query_text],
            n_results=n_results
        )
        return results

if __name__ == "__main__":
    # Quick test
    vs = VectorService()
    print(f"Vector DB initialized at {vs.db_path}")
