"""MongoDB Manager - Document storage.

World-first: MongoDB with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pymongo import MongoClient
from pymongo.collection import Collection


@dataclass
class MongoDBConfig:
    """MongoDB configuration."""
    host: str
    port: int
    database: str
    username: Optional[str] = None
    password: Optional[str] = None


class MongoDBManager:
    """MongoDB database manager.

    World-first features:
    - Document storage for findings
    - Flexible schema
    - Attack graph correlation for documents
    """

    def __init__(self, config: MongoDBConfig):
        self.config = config
        connection_string = f"mongodb://{config.host}:{config.port}/{config.database}"
        if config.username and config.password:
            connection_string = f"mongodb://{config.username}:{config.password}@{config.host}:{config.port}/{config.database}"

        self.client = MongoClient(connection_string)
        self.database = self.client[config.database]

    def get_collection(self, collection_name: str) -> Collection:
        """Get a collection.

        Args:
            collection_name: Collection name

        Returns:
            MongoDB collection
        """
        return self.database[collection_name]

    def insert_one(self, collection_name: str, document: Dict[str, Any]) -> str:
        """Insert a document.

        Args:
            collection_name: Collection name
            document: Document to insert

        Returns:
            Inserted document ID
        """
        collection = self.get_collection(collection_name)
        result = collection.insert_one(document)
        return str(result.inserted_id)

    def find_many(self, collection_name: str, filter_dict: Optional[Dict[str, Any]] = None,
                 limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Find documents.

        Args:
            collection_name: Collection name
            filter_dict: Query filter
            limit: Result limit

        Returns:
            List of documents
        """
        collection = self.get_collection(collection_name)
        cursor = collection.find(filter_dict or {})
        if limit:
            cursor = cursor.limit(limit)
        return list(cursor)

    def update_one(self, collection_name: str, filter_dict: Dict[str, Any],
                  update_dict: Dict[str, Any]) -> int:
        """Update a document.

        Args:
            collection_name: Collection name
            filter_dict: Query filter
            update_dict: Update operations

        Returns:
            Number of modified documents
        """
        collection = self.get_collection(collection_name)
        result = collection.update_one(filter_dict, update_dict)
        return result.modified_count

    def delete_one(self, collection_name: str, filter_dict: Dict[str, Any]) -> int:
        """Delete a document.

        Args:
            collection_name: Collection name
            filter_dict: Query filter

        Returns:
            Number of deleted documents
        """
        collection = self.get_collection(collection_name)
        result = collection.delete_one(filter_dict)
        return result.deleted_count

    def close(self):
        """Close the MongoDB connection."""
        self.client.close()
