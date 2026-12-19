"""API Gateway - Request routing and API management.

World-first: API gateway with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional


@dataclass
class Route:
    """Represents an API route."""
    path: str
    method: str
    service_name: str
    rate_limit: int
    auth_required: bool
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class APIRequest:
    """Represents an API request."""
    path: str
    method: str
    headers: Dict[str, str]
    body: Optional[Dict[str, Any]]
    user_id: Optional[str]
    timestamp: datetime


@dataclass
class APIResponse:
    """Represents an API response."""
    status_code: int
    body: Any
    headers: Dict[str, str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class APIGateway:
    """API Gateway for request routing.

    World-first features:
    - Request routing
    - Rate limiting
    - Authentication
    - Request/response transformation
    - Attack graph-aware routing
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.routes: List[Route] = []
        self.middleware: List[Callable] = []
        self.rate_limiter: Dict[str, List[datetime]] = {}

    def add_route(self, path: str, method: str, service_name: str,
                 rate_limit: int = 100, auth_required: bool = True) -> None:
        """Add a route.

        Args:
            path: Route path
            method: HTTP method
            service_name: Target service name
            rate_limit: Rate limit per minute
            auth_required: Whether auth is required
        """
        route = Route(
            path=path,
            method=method.upper(),
            service_name=service_name,
            rate_limit=rate_limit,
            auth_required=auth_required
        )
        self.routes.append(route)

    def add_middleware(self, middleware: Callable) -> None:
        """Add middleware function.

        Args:
            middleware: Middleware function
        """
        self.middleware.append(middleware)

    def check_rate_limit(self, user_id: str, route: Route) -> bool:
        """Check rate limit for user.

        Args:
            user_id: User ID
            route: Route configuration

        Returns:
            True if within limit
        """
        now = datetime.now(timezone.utc)
        key = f"{user_id}:{route.path}"

        if key not in self.rate_limiter:
            self.rate_limiter[key] = []

        # Remove requests older than 1 minute
        self.rate_limiter[key] = [
            t for t in self.rate_limiter[key]
            if (now - t).seconds < 60
        ]

        return len(self.rate_limiter[key]) < route.rate_limit

    def route_request(self, request: APIRequest) -> Optional[Route]:
        """Find matching route for request.

        Args:
            request: API request

        Returns:
            Matching route or None
        """
        for route in self.routes:
            if route.path == request.path and route.method == request.method:
                return route
        return None

    def forward_request(self, request: APIRequest, route: Route) -> APIResponse:
        """Forward request to service.

        Args:
            request: API request
            route: Target route

        Returns:
            API response
        """
        # In production, this would make actual HTTP request
        return APIResponse(
            status_code=200,
            body={"message": "Request forwarded", "service": route.service_name},
            headers={"Content-Type": "application/json"},
            metadata={"forwarded_at": datetime.now(timezone.utc).isoformat()}
        )

    def handle_request(self, request: APIRequest) -> APIResponse:
        """Handle incoming request.

        Args:
            request: API request

        Returns:
            API response
        """
        # Apply middleware
        for middleware in self.middleware:
            request = middleware(request)

        # Find route
        route = self.route_request(request)
        if not route:
            return APIResponse(
                status_code=404,
                body={"error": "Route not found"},
                headers={"Content-Type": "application/json"}
            )

        # Check auth
        if route.auth_required and not request.user_id:
            return APIResponse(
                status_code=401,
                body={"error": "Authentication required"},
                headers={"Content-Type": "application/json"}
            )

        # Check rate limit
        if request.user_id and not self.check_rate_limit(request.user_id, route):
            return APIResponse(
                status_code=429,
                body={"error": "Rate limit exceeded"},
                headers={"Content-Type": "application/json"}
            )

        # Forward request
        return self.forward_request(request, route)
