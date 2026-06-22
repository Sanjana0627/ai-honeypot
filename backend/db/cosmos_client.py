import os
from azure.cosmos import CosmosClient, PartitionKey, exceptions
from dotenv import load_dotenv

load_dotenv()

ENDPOINT = os.getenv("COSMOS_ENDPOINT")
KEY = os.getenv("COSMOS_KEY")
DATABASE = os.getenv("COSMOS_DATABASE", "honeypotdb")
CONTAINER = os.getenv("COSMOS_CONTAINER", "attacker-profiles")

client = CosmosClient(ENDPOINT, KEY)
database = client.create_database_if_not_exists(id=DATABASE)
container = database.create_container_if_not_exists(
    id=CONTAINER,
    partition_key=PartitionKey(path="/ip")
)

def save_profile(profile: dict):
    try:
        # Cosmos DB requires an 'id' field
        profile["id"] = profile.get("session_id", "unknown")
        container.upsert_item(profile)
        print(f"[DB] Saved profile for session {profile['id']}")
        return True
    except Exception as e:
        print(f"[DB] Error saving profile: {e}")
        return False

def get_all_profiles(limit: int = 50):
    try:
        query = f"SELECT TOP {limit} * FROM c ORDER BY c._ts DESC"
        items = list(container.query_items(query=query, enable_cross_partition_query=True))
        return items
    except Exception as e:
        print(f"[DB] Error fetching profiles: {e}")
        return []

def get_profile_by_session(session_id: str):
    try:
        query = f"SELECT * FROM c WHERE c.session_id = '{session_id}'"
        items = list(container.query_items(query=query, enable_cross_partition_query=True))
        return items[0] if items else None
    except Exception as e:
        print(f"[DB] Error fetching profile: {e}")
        return None

def get_stats():
    try:
        total = list(container.query_items(
            query="SELECT VALUE COUNT(1) FROM c",
            enable_cross_partition_query=True
        ))[0]
        critical = list(container.query_items(
            query="SELECT VALUE COUNT(1) FROM c WHERE c.risk_level = 'CRITICAL'",
            enable_cross_partition_query=True
        ))[0]
        high = list(container.query_items(
            query="SELECT VALUE COUNT(1) FROM c WHERE c.risk_level = 'HIGH'",
            enable_cross_partition_query=True
        ))[0]
        return {"total": total, "critical": critical, "high": high}
    except Exception as e:
        print(f"[DB] Error fetching stats: {e}")
        return {"total": 0, "critical": 0, "high": 0}
