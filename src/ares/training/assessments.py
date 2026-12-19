"""Assessment Manager - Quizzes and exams.

World-first: Assessment system with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class QuestionType(str, Enum):
    """Question types."""
    MULTIPLE_CHOICE = "multiple_choice"
    TRUE_FALSE = "true_false"
    SHORT_ANSWER = "short_answer"
    CODE_CHALLENGE = "code_challenge"


@dataclass
class Question:
    """Represents an assessment question."""
    id: str
    question_type: QuestionType
    question: str
    options: List[str]
    correct_answer: str
    points: int
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class Assessment:
    """Represents an assessment."""
    id: str
    title: str
    description: str
    course_id: str
    questions: List[str]  # Question IDs
    time_limit_minutes: int
    passing_score: int
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class AssessmentAttempt:
    """Represents an assessment attempt."""
    id: str
    user_id: str
    assessment_id: str
    started_at: datetime
    completed_at: Optional[datetime]
    score: float
    passed: bool
    answers: Dict[str, str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AssessmentManager:
    """Assessment manager.

    World-first features:
    - Quiz creation
    - Exam proctoring
    - Attack graph-aware assessments
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.questions: Dict[str, Question] = {}
        self.assessments: Dict[str, Assessment] = {}
        self.attempts: Dict[str, List[AssessmentAttempt]] = {}
        self._load_default_questions()

    def _load_default_questions(self) -> None:
        """Load default questions."""
        self.questions = {
            "q1": Question(
                id="q1",
                question_type=QuestionType.MULTIPLE_CHOICE,
                question="What is the primary purpose of attack graph correlation?",
                options=["To visualize vulnerabilities", "To correlate security findings", "To encrypt data", "To scan code"],
                correct_answer="To correlate security findings",
                points=10,
                metadata={"attack_graph_correlated": True}
            ),
            "q2": Question(
                id="q2",
                question_type=QuestionType.TRUE_FALSE,
                question="Zero Trust architecture assumes trust by default.",
                options=["True", "False"],
                correct_answer="False",
                points=5,
                metadata={}
            ),
            "q3": Question(
                id="q3",
                question_type=QuestionType.MULTIPLE_CHOICE,
                question="Which database is best suited for graph data?",
                options=["PostgreSQL", "MongoDB", "Neo4j", "ClickHouse"],
                correct_answer="Neo4j",
                points=10,
                metadata={}
            )
        }

    def create_question(self, question_type: QuestionType, question: str,
                       options: List[str], correct_answer: str, points: int) -> Question:
        """Create a question.

        Args:
            question_type: Question type
            question: Question text
            options: Answer options
            correct_answer: Correct answer
            points: Points

        Returns:
            Created question
        """
        import uuid
        q = Question(
            id=f"question-{uuid.uuid4()}",
            question_type=question_type,
            question=question,
            options=options,
            correct_answer=correct_answer,
            points=points,
            metadata={}
        )
        self.questions[q.id] = q
        return q

    def create_assessment(self, title: str, description: str, course_id: str,
                         question_ids: List[str], time_limit_minutes: int,
                         passing_score: int) -> Assessment:
        """Create an assessment.

        Args:
            title: Assessment title
            description: Description
            course_id: Course ID
            question_ids: Question IDs
            time_limit_minutes: Time limit
            passing_score: Passing score

        Returns:
            Created assessment
        """
        import uuid
        assessment = Assessment(
            id=f"assessment-{uuid.uuid4()}",
            title=title,
            description=description,
            course_id=course_id,
            questions=question_ids,
            time_limit_minutes=time_limit_minutes,
            passing_score=passing_score,
            created_at=datetime.now(timezone.utc),
            metadata={}
        )
        self.assessments[assessment.id] = assessment
        return assessment

    def start_attempt(self, user_id: str, assessment_id: str) -> AssessmentAttempt:
        """Start an assessment attempt.

        Args:
            user_id: User ID
            assessment_id: Assessment ID

        Returns:
            Assessment attempt
        """
        import uuid

        attempt = AssessmentAttempt(
            id=f"attempt-{uuid.uuid4()}",
            user_id=user_id,
            assessment_id=assessment_id,
            started_at=datetime.now(timezone.utc),
            completed_at=None,
            score=0.0,
            passed=False,
            answers={}
        )

        if user_id not in self.attempts:
            self.attempts[user_id] = []
        self.attempts[user_id].append(attempt)

        return attempt

    def submit_attempt(self, attempt_id: str, answers: Dict[str, str]) -> AssessmentAttempt:
        """Submit an assessment attempt.

        Args:
            attempt_id: Attempt ID
            answers: Question answers

        Returns:
            Graded attempt
        """
        # Find attempt
        attempt = None
        for user_attempts in self.attempts.values():
            for a in user_attempts:
                if a.id == attempt_id:
                    attempt = a
                    break
            if attempt:
                break

        if not attempt:
            raise ValueError("Attempt not found")

        assessment = self.assessments.get(attempt.assessment_id)
        if not assessment:
            raise ValueError("Assessment not found")

        # Grade answers
        total_points = 0
        earned_points = 0

        for question_id in assessment.questions:
            question = self.questions.get(question_id)
            if question:
                total_points += question.points
                user_answer = answers.get(question_id)
                if user_answer == question.correct_answer:
                    earned_points += question.points

        attempt.answers = answers
        attempt.score = (earned_points / total_points * 100) if total_points > 0 else 0
        attempt.passed = attempt.score >= assessment.passing_score
        attempt.completed_at = datetime.now(timezone.utc)

        return attempt

    def get_assessment(self, assessment_id: str) -> Optional[Assessment]:
        """Get an assessment by ID.

        Args:
            assessment_id: Assessment ID

        Returns:
            Assessment or None
        """
        return self.assessments.get(assessment_id)

    def get_user_attempts(self, user_id: str, assessment_id: Optional[str] = None) -> List[AssessmentAttempt]:
        """Get user's assessment attempts.

        Args:
            user_id: User ID
            assessment_id: Optional assessment filter

        Returns:
            List of attempts
        """
        attempts = self.attempts.get(user_id, [])
        if assessment_id:
            return [a for a in attempts if a.assessment_id == assessment_id]
        return attempts

    def get_assessment_summary(self) -> Dict[str, Any]:
        """Get assessment summary."""
        total_attempts = sum(len(attempts) for attempts in self.attempts.values())
        passed = sum(
            sum(1 for a in attempts if a.passed)
            for attempts in self.attempts.values()
        )

        return {
            "total_questions": len(self.questions),
            "total_assessments": len(self.assessments),
            "total_attempts": total_attempts,
            "passed_attempts": passed
        }
