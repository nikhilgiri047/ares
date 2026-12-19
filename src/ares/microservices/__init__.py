"""Microservices Architecture - Service discovery and communication.

World-first: Microservices with attack graph correlation and evidence chaining."""

from .discovery import ServiceDiscovery
from .gateway import APIGateway
from .events import EventBus

__all__ = ["ServiceDiscovery", "APIGateway", "EventBus"]
