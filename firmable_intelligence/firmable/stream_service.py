from typing import Optional, Dict, Any, List
import json
import redis
import os
from datetime import datetime

class StreamService:
    """Handles message production and consumption using Redis Streams."""
    
    def __init__(self):
        self.redis_host = os.getenv("REDIS_HOST", "localhost")
        self.redis_port = int(os.getenv("REDIS_PORT", "6379"))
        self.redis_url = f"redis://{self.redis_host}:{self.redis_port}"
        self.redis_client = redis.from_url(self.redis_url, decode_responses=True)
        self.stream_name = "firmable_pipeline_stream"
        # Defaults for stream operations
        self.group_name = "firmable_worker_group"
        self.consumer_name = os.getenv("CONSUMER_NAME", "worker-1")

    def produce(self, message_type: str, data: Dict[str, Any]) -> str:
        """Push a message to the stream."""
        payload = {
            "type": message_type,
            "data": json.dumps(data),
            "timestamp": str(datetime.now().isoformat())
        }
        # XADD adds an entry to the stream
        message_id = self.redis_client.xadd(self.stream_name, payload)
        return message_id

    def setup_group(self):
        """Ensure the consumer group exists."""
        try:
            self.redis_client.xgroup_create(
                self.stream_name, self.group_name, id="0", mkstream=True
            )
        except redis.exceptions.ResponseError as e:
            if "Already EXISTS" in str(e) or "BUSYGROUP" in str(e):
                pass
            else:
                raise e


    def consume_messages(self, count: int = 10, block_ms: int = 2000, worker_id: Optional[str] = None) -> List[tuple]:
        """
        Consume messages from the stream using XREADGROUP.
        """
        try:
            # Use ">" to get messages that have not been delivered to any other consumer
            results = self.redis_client.xreadgroup(
                self.group_name,
                worker_id or self.consumer_name,
                {self.stream_name: ">"},
                count=count,
                block=block_ms
            )
            # results is a list of tuples: [ (stream_name, [(message_id, data_dict), ...]), ... ]
            return {stream_name: messages for stream_name, messages in results}
        except Exception as e:
            print(f"Error consuming from stream: {e}")
            return []

    def acknowledge(self, message_id: str):
        """Acknowledge processing of a message."""
        self.redis_client.xack(self.stream_name, self.group_name, message_id)

if __name__ == "__main__":
    # Quick test
    s = StreamService()
    s.setup_group()
    print(f"Stream name: {s.stream_name}")
    print(f"Group: {s.group_name}")
