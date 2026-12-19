"""Voice Interface - Whisper-based voice commands.

World-first: Voice interface with attack graph correlation."""

from .whisper import WhisperVoiceInterface
from .commands import VoiceCommandProcessor

__all__ = ["WhisperVoiceInterface", "VoiceCommandProcessor"]
