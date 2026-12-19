"""RBAC - Role-Based Access Control.

World-first: RBAC with attack graph correlation."""

from .roles import RoleManager
from .permissions import PermissionManager
from .rbac import RBACManager

__all__ = ["RoleManager", "PermissionManager", "RBACManager"]
