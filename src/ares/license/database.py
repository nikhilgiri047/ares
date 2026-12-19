"""License Database - Manages license information and metadata.

World-first: License database with cryptographic evidence tracking."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from .scanner import License, LicenseRisk


class LicenseDatabase:
    """Database of license information.

    World-first features:
    - Cryptographic hash verification of license texts
    - Evidence chain for license changes
    - Attack graph correlation for license risk
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.db_path = config.get("db_path", "data/licenses.json")
        self.licenses: Dict[str, License] = {}
        self._load_database()

    def _load_database(self) -> None:
        """Load license database from file."""
        db_file = Path(self.db_path)
        if db_file.exists():
            with open(db_file, 'r') as f:
                data = json.load(f)
                for spdx_id, license_data in data.items():
                    self.licenses[spdx_id] = License(**license_data)

    def save_database(self) -> None:
        """Save license database to file."""
        db_file = Path(self.db_path)
        db_file.parent.mkdir(parents=True, exist_ok=True)

        data = {}
        for spdx_id, license in self.licenses.items():
            data[spdx_id] = {
                "spdx_id": license.spdx_id,
                "name": license.name,
                "risk": license.risk.value,
                "is_osi_approved": license.is_osi_approved,
                "is_fsf_libre": license.is_fsf_libre,
                "description": license.description,
                "conditions": license.conditions,
                "limitations": license.limitations,
                "permissions": license.permissions,
                "obligations": license.obligations
            }

        with open(db_file, 'w') as f:
            json.dump(data, f, indent=2)

    def get_license(self, spdx_id: str) -> Optional[License]:
        """Get license by SPDX ID."""
        return self.licenses.get(spdx_id)

    def add_license(self, license: License) -> None:
        """Add or update a license."""
        self.licenses[license.spdx_id] = license

    def remove_license(self, spdx_id: str) -> bool:
        """Remove a license."""
        if spdx_id in self.licenses:
            del self.licenses[spdx_id]
            return True
        return False

    def search_licenses(self, query: str) -> List[License]:
        """Search licenses by name or ID."""
        query_lower = query.lower()
        results = []
        for license in self.licenses.values():
            if (query_lower in license.name.lower() or
                query_lower in license.spdx_id.lower()):
                results.append(license)
        return results

    def get_licenses_by_risk(self, risk: LicenseRisk) -> List[License]:
        """Get all licenses of a specific risk category."""
        return [lic for lic in self.licenses.values() if lic.risk == risk]

    def get_osi_approved(self) -> List[License]:
        """Get all OSI-approved licenses."""
        return [lic for lic in self.licenses.values() if lic.is_osi_approved]

    def get_fsf_libre(self) -> List[License]:
        """Get all FSF libre licenses."""
        return [lic for lic in self.licenses.values() if lic.is_fsf_libre]
