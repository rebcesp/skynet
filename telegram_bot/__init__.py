"""
Telegram Bot package.
"""

from .bot import TelegramBot, notify, wait_for_approval

__all__ = ["TelegramBot", "notify", "wait_for_approval"]
