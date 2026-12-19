"""Multi-Database Strategy - PostgreSQL, MongoDB, Neo4j, ClickHouse.

World-first: Multi-database with attack graph correlation and evidence chaining."""

from .postgres import PostgreSQLManager
from .mongodb import MongoDBManager
from .neo4j import Neo4jManager
from .clickhouse import ClickHouseManager
from .multi_db import MultiDatabaseManager

__all__ = ["PostgreSQLManager", "MongoDBManager", "Neo4jManager", "ClickHouseManager", "MultiDatabaseManager"]
