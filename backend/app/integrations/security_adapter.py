"""Security engine adapter resolver.

Provides a single entry point (`get_security_engine`) for the backend services.
When `SECURITY_ENGINE_MODE=real`, returns `RealSecurityEngineAdapter` backed by
the teammate's `security/` and `services/action_service.py` pipeline.
"""

import logging

from app.config import get_settings
from app.integrations.mock_security_adapter import MockSecurityAdapter
from app.integrations.real_security_adapter import RealSecurityEngineAdapter
from app.integrations.security_contract import SecurityEngineProtocol

logger = logging.getLogger(__name__)


def _load_real_security_engine() -> SecurityEngineProtocol | None:
    """Return the RealSecurityEngineAdapter wrapping the teammate's engine."""
    settings = get_settings()
    return RealSecurityEngineAdapter(use_llm=settings.local_llm_enabled)


def get_security_engine() -> SecurityEngineProtocol:
    """Return the active SecurityEngineProtocol implementation."""
    settings = get_settings()

    if settings.security_engine_mode == "real":
        real_engine = _load_real_security_engine()
        if real_engine is not None:
            return real_engine
        logger.warning(
            "SECURITY_ENGINE_MODE=real requested, but engine could not be loaded. "
            "Falling back to MockSecurityAdapter."
        )

    return MockSecurityAdapter()
