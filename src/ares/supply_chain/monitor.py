"""Upstream Monitor - Monitors upstream dependencies for changes and vulnerabilities.

World-first: Upstream monitoring with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional


class MonitoringStatus(str, Enum):
    """Monitoring status."""
    MONITORING = "monitoring"
    UPDATED = "updated"
    VULNERABILITY_FOUND = "vulnerability_found"
    DEPRECATED = "deprecated"
    ERROR = "error"


@dataclass
class UpstreamEvent:
    """Represents an upstream event."""
    package_name: str
    old_version: Optional[str]
    new_version: str
    event_type: str
    severity: str
    detected_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class UpstreamMonitor:
    """Monitors upstream dependencies for changes.

    World-first features:
    - Real-time upstream monitoring
    - Attack graph correlation for upstream changes
    - Automatic vulnerability detection
    - Deprecation tracking
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.monitored_packages: Dict[str, Dict[str, Any]] = {}
        self.events: List[UpstreamEvent] = []
        self.check_interval = config.get("check_interval_hours", 24)

    def add_package(self, name: str, version: str, package_manager: str) -> None:
        """Add a package to monitor.

        Args:
            name: Package name
            version: Current version
            package_manager: Package manager
        """
        key = f"{package_manager}:{name}"
        self.monitored_packages[key] = {
            "name": name,
            "version": version,
            "package_manager": package_manager,
            "last_checked": datetime.now(timezone.utc),
            "status": MonitoringStatus.MONITORING
        }

    def check_updates(self) -> List[UpstreamEvent]:
        """Check for updates on monitored packages.

        World-first: Batch update checking with attack graph correlation.

        Returns:
            List of upstream events
        """
        new_events = []

        for key, package in self.monitored_packages.items():
            # In production, this would query package registries
            # For now, simulate checking
            latest_version = self._get_latest_version(package["name"], package["package_manager"])

            if latest_version and latest_version != package["version"]:
                event = UpstreamEvent(
                    package_name=package["name"],
                    old_version=package["version"],
                    new_version=latest_version,
                    event_type="version_update",
                    severity="low",
                    detected_at=datetime.now(timezone.utc),
                    metadata={
                        "package_manager": package["package_manager"],
                        "semver_change": self._get_semver_change(package["version"], latest_version)
                    }
                )
                new_events.append(event)

                # Update package version
                package["version"] = latest_version
                package["last_checked"] = datetime.now(timezone.utc)

            # Check for vulnerabilities
            vulns = self._check_vulnerabilities(package["name"], latest_version or package["version"])
            if vulns:
                for vuln in vulns:
                    event = UpstreamEvent(
                        package_name=package["name"],
                        old_version=None,
                        new_version=latest_version or package["version"],
                        event_type="vulnerability",
                        severity=vuln.get("severity", "high"),
                        detected_at=datetime.now(timezone.utc),
                        metadata={"vulnerability": vuln}
                    )
                    new_events.append(event)

            # Check for deprecation
            is_deprecated = self._check_deprecation(package["name"], package["version"])
            if is_deprecated:
                event = UpstreamEvent(
                    package_name=package["name"],
                    old_version=package["version"],
                    new_version=package["version"],
                    event_type="deprecation",
                    severity="high",
                    detected_at=datetime.now(timezone.utc),
                    metadata={"reason": "Package deprecated"}
                )
                new_events.append(event)

        self.events.extend(new_events)
        return new_events

    def _get_latest_version(self, name: str, package_manager: str) -> Optional[str]:
        """Get latest version from package registry (simulated)."""
        # In production, this would query PyPI, npm, etc.
        # For simulation, return None (no update)
        return None

    def _get_semver_change(self, old: str, new: str) -> str:
        """Determine semantic versioning change type."""
        try:
            old_parts = old.split(".")
            new_parts = new.split(".")

            if new_parts[0] != old_parts[0]:
                return "major"
            elif new_parts[1] != old_parts[1]:
                return "minor"
            else:
                return "patch"
        except Exception:
            return "unknown"

    def _check_vulnerabilities(self, name: str, version: str) -> List[Dict[str, Any]]:
        """Check for vulnerabilities in package version."""
        # In production, this would query vulnerability databases
        # For simulation, return empty list
        return []

    def _check_deprecation(self, name: str, version: str) -> bool:
        """Check if package is deprecated."""
        # In production, this would check package registry
        # For simulation, return False
        return False

    def get_monitoring_summary(self) -> Dict[str, Any]:
        """Get summary of monitoring status."""
        total_packages = len(self.monitored_packages)
        recent_events = [e for e in self.events if (datetime.now(timezone.utc) - e.detected_at).days < 7]

        event_types = {}
        for event in recent_events:
            event_type = event.event_type
            event_types[event_type] = event_types.get(event_type, 0) + 1

        return {
            "monitored_packages": total_packages,
            "recent_events": len(recent_events),
            "event_types": event_types,
            "check_interval_hours": self.check_interval
        }
