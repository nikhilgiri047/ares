"""Training and Certification Platform - Learning and certification system.

World-first: Training platform with attack graph correlation."""

from .courses import CourseManager
from .certifications import CertificationManager
from .assessments import AssessmentManager
from .progress import ProgressTracker

__all__ = ["CourseManager", "CertificationManager", "AssessmentManager", "ProgressTracker"]
