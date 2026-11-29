import json
import sys
from firmable_intelligence.firmable.stream_service import StreamService
from firmable_intelligence.firmable.vector_service import VectorService

def test_infrastructure():
    print("Testing StreamService...")
    stream_service = StreamService()
    stream_service.setup_group()
    # Test produce
    msg_id = stream_service.produce("test_msg_type", {"test": "data"})
    print(f"Produced message {msg_id}")
    
    # Test consume
    results = stream_service.consume_messages(worker_id="test_worker", count=1)
    # Note: results is a list of lists. 
    # Because it's from XREADGROUP, it might be empty if No more messages or if consumed by someone else.
    if results:
        for stream_name, messages in results:
            for message_id, data_dict in messages:
                print(f"Consumed message {message_id} from {stream_name}: {data_dict}")
    else:
        print("No messages consumed (this is okay if none were available)")
    
    print("Testing VectorService...")
    vector_service = VectorService()
    # Try a simple query to see if it connects to ChromaDB
    try:
        # Using query_rules instead of non-existent query
        results = vector_service.query_rules(
            query_text="test query",
            n_results=1
        )
        print(f"VectorService test query result: {results}")
    except Exception as e:
        print(f"VectorService test query failed: {e}")


if __name__ == "__main__":
    test_infrastructure()
