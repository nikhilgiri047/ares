"""Certification Manager - Certification system.

World-first: Certification system with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional


class CertificationLevel(str, Enum):
    """Certification levels."""
    ASSOCIATE = "associate"
    PROFESSIONAL = "professional"
    EXPERT = "expert"
    MASTER = "master"


@dataclass
class Certification:
    """Represents a certification."""
    id: str
    name: str
    description: str
    level: CertificationLevel
    required_courses: List[str]
    exam_duration_hours: int
    passing_score: int
    validity_years: int
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class UserCertification:
    """Represents a user's certification."""
    id: str
    user_id: str
    certification_id: str
    issued_at: datetime
    expires_at: datetime
    score: int
    certificate_number: str
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class CertificationManager:
    """Certification manager.

    World-first features:
    - Certification exams
    - Certificate issuance
    - Attack graph-aware certifications
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.certifications: Dict[str, Certification] = {}
        self.user_certifications: Dict[str, List[UserCertification]] = {}
        self._load_default_certifications()

    def _load_default_certifications(self) -> None:
        """Load default certifications."""
        self.certifications = {
            "ares-associate": Certification(
                id="ares-associate",
                name="ARES Associate",
                description="Entry-level ARES certification",
                level=CertificationLevel.ASSOCIATE,
                required_courses=["ares-fundamentals"],
                exam_duration_hours=2,
                passing_score=70,
                validity_years=2,
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "ares-professional": Certification(
                id="ares-professional",
                name="ARES Professional",
                description="Professional-level ARES certification",
                level=CertificationLevel.PROFESSIONAL,
                required_courses=["ares-fundamentals", "vulnerability-management"],
                exam_duration_hours=3,
                passing_score=75,
                validity_years=3,
                created_at=datetime.now(timezone.utc)
            ),
            "ares-expert": Certification(
                id="ares-expert",
                name="ARES Expert",
                description="Expert-level ARES certification",
                level=CertificationLevel.EXPERT,
                required_courses=["attack-graph-analysis", "threat-modeling"],
                exam_duration_hours=4,
                passing_score=80,
                validity_years=3,
                created_at=datetime.now(timezone.utc)
            ),
            "ares-master": Certification(
                id="ares-master",
                name="ARES Master",
                description="Master-level ARES certification",
                level=CertificationLevel.MASTER,
                required_courses=["ares-expert"],
                exam_duration_hours=6,
                passing_score=85,
                validity_years=5,
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_certification(self, name: str, description: str, level: CertificationLevel,
                            required_courses: List[str], exam_duration_hours: int,
                            passing_score: int, validity_years: int) -> Certification:
        """Create a certification.

        Args:
            name: Certification name
            description: Description
            level: Certification level
            required_courses: Required course IDs
            exam_duration_hours: Exam duration
            passing_score: Passing score
            validity_years: Validity in years

        Returns:
            Created certification
        """
        import uuid
        certification = Certification(
            id=f"cert-{uuid.uuid4()}",
            name=name,
            description=description,
            level=level,
            required_courses=required_courses,
            exam_duration_hours=exam_duration_hours,
            passing_score=passing_score,
            validity_years=validity_years,
            created_at=datetime.now(timezone.utc),
            metadata={}
        )
        self.certifications[certification.id] = certification
        return certification

    def issue_certification(self, user_id: str, certification_id: str, score: int) -> UserCertification:
        """Issue a certification to a user.

        Args:
            user_id: User ID
            certification_id: Certification ID
            score: Exam score

        Returns:
            User certification
        """
        import uuid

        certification = self.certifications.get(certification_id)
        if not certification:
            raise ValueError(f"Certification {certification_id} not found")

        if score < certification.passing_score:
            raise ValueError(f"Score {score} below passing score {certification.passing_score}")

        issued_at = datetime.now(timezone.utc)
        expires_at = issued_at + timedelta(days=certification.validity_years * 365)

        user_cert = UserCertification(
            id=f"user-cert-{uuid.uuid4()}",
            user_id=user_id,
            certification_id=certification_id,
            issued_at=issued_at,
            expires_at=expires_at,
            score=score,
            certificate_number=f"ARES-{uuid.uuid4().hex[:12].upper()}",
            metadata={}
        )

        if user_id not in self.user_certifications:
            self.user_certifications[user_id] = []
        self.user_certifications[user_id].append(user_cert)

        return user_cert

    def get_user_certifications(self, user_id: str) -> List[UserCertification]:
        """Get user's certifications.

        Args:
            user_id: User ID

        Returns:
            List of certifications
        """
        return self.user_certifications.get(user_id, [])

    def get_active_certifications(self, user_id: str) -> List[UserCertification]:
        """Get user's active (non-expired) certifications.

        Args:
            user_id: User ID

        Returns:
            List of active certifications
        """
        now = datetime.now(timezone.utc)
        return [c for c in self.get_user_certifications(user_id) if c.expires_at > now]

    def get_expired_certifications(self, user_id: str) -> List[UserCertification]:
        """Get user's expired certifications.

        Args:
            user_id: User ID

        Returns:
            List of expired certifications
        """
        now = datetime.now(timezone.utc)
        return [c for c in self.get_user_certifications(user_id) if c.expires_at <= now]

    def renew_certification(self, user_id: str, certification_id: str) -> UserCertification:
        """Renew a certification.

        Args:
            user_id: User ID
            certification_id: Certification ID

        Returns:
            Renewed certification
        """
        # Find existing certification
        existing = next(
            (c for c in self.user_certifications.get(user_id, [])
             if c.certification_id == certification_id),
            None
        )

        if not existing:
            raise ValueError("Certification not found")

        # Issue new certification
        return self.issue_certification(user_id, certification_id, existing.score)

    def get_certification(self, certification_id: str) -> Optional[Certification]:
        """Get a certification by ID.

        Args:
            certification_id: Certification ID

        Returns:
            Certification or None
        """
        return self.certifications.get(certification_id)

    def get_certification_summary(self) -> Dict[str, Any]:
        """Get certification summary."""
        by_level = {}
        for cert in self.certifications.values():
            level = cert.level.value
            by_level[level] = by_level.get(level, 0) + 1

        total_issued = sum(len(certs) for certs in self.user_certifications.values())
        now = datetime.now(timezone.utc)
        active = sum(
            sum(1 for c in certs if c.expires_at > now)
            for certs in self.user_certifications.values()
        )

        return {
            "total_certifications": len(self.certifications),
            "by_level": by_level,
            "total_issued": total_issued,
            "active_certifications": active
        }
