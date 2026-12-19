# Contributing to ARES

Thank you for your interest in contributing to ARES!

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/your_username/ares.git`
3. Install dependencies: `pip install -e ".[dev]"`
4. Run the backend: `python -m src/ares/main.py`
5. Run the frontend: `cd frontend && npm run dev`
6. Run tests: `cd src && pytest tests -q`

## Development

- Backend: FastAPI with Python 3.11+
- Frontend: React + Tailwind CSS + D3.js
- Database: SQLite with WAL mode
- Follow the existing code style and patterns
- Add tests for new features
- Update documentation as needed

## Pull Request Process

1. Ensure all tests pass
2. Add new endpoints or pages with proper API documentation
3. Ensure CSP compliance - no external CDNs
4. Submit a PR with a clear description of changes

## Reporting Issues

- Use the bug report template for bugs
- Use the feature request template for new features
- Include reproduction steps and expected behavior
- Mention affected components (DAST, SAST, AI, etc.)
