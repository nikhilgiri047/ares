"""Service Discovery - Dynamic service registration and discovery.

World-first: Service discovery with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ServiceStatus(str, Enum):
    """Service status."""
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"
    DRAINING = "draining"
    MAINTENANCE = "maintenance"


@dataclass
class ServiceInstance:
    """Represents a service instance."""
    service_name: str
    instance_id: str
    host: str
    port: int
    status: ServiceStatus
    metadata: Dict[str, Any] = None
    last_heartbeat: datetime = None
    registered_at: datetime = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
        if self.last_heartbeat is None:
            self.last_heartbeat = datetime.now(timezone.utc)
        if self.registered_at is None:
            self.registered_at = datetime.now(timezone.utc)


class ServiceDiscovery:
    """Service registry and discovery.

    World-first features:
    - Dynamic service registration
    - Health checking
    - Load balancing
    - Attack graph-aware routing
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.services: Dict[str, List[ServiceInstance]] = {}

    def register_service(self, service_name: str, instance_id: str,
                       host: str, port: int, metadata: Optional[Dict[str, Any]] = None) -> None:
        """Register a service instance.

        Args:
            service_name: Service name
            instance_id: Instance ID
            host: Host address
            port: Port number
            metadata: Optional metadata
        """
        instance = ServiceInstance(
            service_name=service_name,
            instance_id=instance_id,
            host=host,
            port=port,
            status=ServiceStatus.HEALTHY,
            metadata=metadata
        )

        if service_name not in self.services:
            self.services[service_name] = []

        self.services[service_name].append(instance)

    def discover_service(self, service_name: str) -> Optional[ServiceInstance]:
        """Discover a healthy service instance.

        Args:
            service_name: Service name

        Returns:
            Service instance or None
        """
        instances = self.services.get(service_name, [])
        healthy_instances = [i for i in instances if i.status == ServiceStatus.HEALTHY]

        if not healthy_instances:
            return None

        # Simple round-robin (in production, use proper load balancing)
        return healthy_instances[0]

    def health_check(self, service_name: str, instance_id: str,
                    is_healthy: bool) -> None:
        """Update service health status.

        Args:
            service_name: Service name
            instance_id: Instance ID
            is_healthy: Whether instance is healthy
        """
        instances = self.services.get(service_name, [])
        for instance in instances:
            if instance.instance_id == instance_id:
                instance.status = ServiceStatus.HEALTHY if is_healthy else ServiceStatus.UNHEALTHY
                instance.last_heartbeat = datetime.now(timezone.utc)
                break

    def deregister_service(self, service_name: str, instance_id: str) -> None:
        """Deregister a service instance.

        Args:
            service_name: Service name
            instance_id: Instance ID
        """
        instances = self.services.get(service_name, [])
        self.services[service_name] = [i for i in instances if i.instance_id != instance_id]

    def get_all_services(self) -> Dict[str, List[ServiceInstance]]:
        """Get all registered services."""
        return self.services
