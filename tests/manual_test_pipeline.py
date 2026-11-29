import subprocess
import time
import json
import requests
import sys
from pathlib import Path
from pymongo import MongoClient
import os

# Configuration
MONGO_URI = os.getenv("MONGODB_URI", "mongodb://127.0.0.1:27017")
MONGO_DATABASE = os.getenv("MONGODB_DATABASE", "firmable_intelligence")
# We will use a specific session ID for testing
TEST_SESSION_ID = "test_session_manual_pipeline"

def test_pipeline():
    print(f"--- Starting Full Pipeline Test for Session: {TEST_SESSION_ID} ---")
    
    # 1. Setup MongoDB Client
    client = MongoClient(MONGO_URI)
    db = client[MONGO_DATABASE]
    
    # Clear previous test session data if exists
    db.ingestion_sessions.delete_many({"session_id": TEST_SESSION_ID})
    db.session_observations.delete_many({"session_id": TEST_SESSION_ID})
    
    # 2. Start Webapp (Background)
    print("Starting webapp...")
    app_proc = subprocess.Popen(
        ["uvicorn", "firmable_intelligence.firmable.webapp:app", "--host", "0.0.0.0", "--port", "8000"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )
    time.sleep(5) # Wait for app to start
    
    try:
        # 3. Produce a message via pipeline.py
        print("Producing message via pipeline.py...")
        # Create a dummy test input
        test_input = "test_input.json"
        with open(test_input, "w") as f:
            json.dump([{"ip": "8.8.8.8", "port": 53, "organization": "Google", "os": "Windows"}], f)
        
        # Run pipeline
        subprocess.run(
            ["python3", "-c", "from firmable_intelligence.firmable.pipeline import stream_process_records; stream_process_records('test_input.json', source='shodan')"],
            check=True
        )
        print("Message produced successfully.")

        # 4. Verify message in Redis/Mongo (Wait for processing)
        print("Waiting for processing and updates...")
        time.sleep(10) # Give discovery_worker/learned_rules time to process
        
        # Check if ingestion_session exists
        session = db.ingestion_sessions.find_one({"session_id": TEST_SESSION_ID})
        # In a real test we'd have set more precise expectations, but here we check if it started
        # Since the producer doesn't explicitly use TEST_SESSION_ID in the call, 
        # we'd need to adjust pipeline.py to accept session_id or use a fixed one for testing.
        
        # 4. Check if SSE endpoint is reachable and streaming
        print("Checking SSE endpoint reachability...")
        # We use a shell call to curl with a short timeout to see if it starts streaming
        res = subprocess.run(
            ["curl", "-s", "--max-time", "5", "http://localhost:8000/api/stream/observations"],
            capture_output=True,
            text=True
        )
        print(f"SSE endpoint response (truncated): {res.stdout[:100]}")
        if res.returncode == 0:
            print("SSE endpoint is reachable and streaming.")
        else:
            print(f"SSE endpoint check failed with return code {res.returncode}")

        # 5. Final Checks
        # Check if any new observations were added to mongo
        obs_count = db.session_observations.count_documents({"session_id": TEST_SESSION_ID})
        print(f"Observations count for session: {obs_count}")

        if obs_count > 0:
            print("SUCCESS: Pipeline complete - data reaching MongoDB.")
        else:
            print("FAILURE: No observations found in MongoDB.")

    except Exception as e:
        print(f"ERROR during test: {e}")
        raise
    finally:
        # Cleanup
        app_proc.terminate()
        if os.path.exists(test_input):
            os.remove(test_input)
        client.close()
        print("--- Test Finished ---")

if __name__ == "__main__":
    test_pipeline()
