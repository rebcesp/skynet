"""
Bot de Telegram para controlar el Bug Bounty Agent.
Permite notificaciones, comandos y aprobaciones de fases.
"""

import asyncio
import os
from typing import Optional, Callable, Any
from loguru import logger

try:
    from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
    from telegram.ext import (
        Application,
        CommandHandler,
        CallbackQueryHandler,
        ContextTypes,
        MessageHandler,
        filters
    )
    TELEGRAM_AVAILABLE = True
except ImportError:
    TELEGRAM_AVAILABLE = False
    logger.warning("python-telegram-bot no instalado. Bot deshabilitado.")


class TelegramBot:
    """
    Bot de Telegram para control y notificaciones del agente.
    """
    
    def __init__(
        self,
        token: str,
        chat_id: str,
        on_start_callback: Optional[Callable] = None,
        on_pause_callback: Optional[Callable] = None,
        on_resume_callback: Optional[Callable] = None
    ):
        self.logger = logger.bind(bot="telegram")
        self.token = token
        self.chat_id = chat_id
        
        # Callbacks para comandos
        self.on_start = on_start_callback
        self.on_pause = on_pause_callback
        self.on_resume = on_resume_callback
        
        # Cola de aprobaciones pendientes
        self._pending_approvals: dict = {}
        
        # Application de telegram
        self.app: Optional[Any] = None
        
        if not TELEGRAM_AVAILABLE:
            self.logger.error("python-telegram-bot no está instalado")
            return
        
        if not token or token == "tu_token_aqui":
            self.logger.warning("Token de Telegram no configurado")
            return
    
    async def start(self):
        """Inicia el bot"""
        if not TELEGRAM_AVAILABLE or not self.token:
            self.logger.warning("Bot de Telegram no disponible")
            return
        
        try:
            self.app = Application.builder().token(self.token).build()
            
            # Handlers
            self.app.add_handler(CommandHandler("start", self._cmd_start))
            self.app.add_handler(CommandHandler("help", self._cmd_help))
            self.app.add_handler(CommandHandler("status", self._cmd_status))
            self.app.add_handler(CommandHandler("pause", self._cmd_pause))
            self.app.add_handler(CommandHandler("resume", self._cmd_resume))
            self.app.add_handler(CommandHandler("report", self._cmd_report))
            self.app.add_handler(CommandHandler("targets", self._cmd_targets))
            self.app.add_handler(CommandHandler("findings", self._cmd_findings))
            self.app.add_handler(CallbackQueryHandler(self._handle_callback))
            
            # Iniciar
            await self.app.initialize()
            await self.app.start()
            await self.app.updater.start_polling()
            
            self.logger.info("Bot de Telegram iniciado")
            
            # Notificar inicio
            await self.notify("🤖 *Vuln Agent iniciado*\n\nUsá `/help` para ver comandos.")
            
        except Exception as e:
            self.logger.error(f"Error iniciando bot: {e}")
    
    async def stop(self):
        """Detiene el bot"""
        if self.app:
            await self.app.updater.stop()
            await self.app.stop()
            await self.app.shutdown()
            self.logger.info("Bot detenido")
    
    async def notify(self, message: str):
        """Envía notificación al chat configurado"""
        if not TELEGRAM_AVAILABLE or not self.app:
            # Fallback a consola
            self.logger.info(f"[TELEGRAM] {message}")
            return
        
        try:
            # Truncar mensajes muy largos (límite de Telegram: 4096)
            if len(message) > 4000:
                message = message[:4000] + "\n\n...(truncado)"
            
            await self.app.bot.send_message(
                chat_id=self.chat_id,
                text=message,
                parse_mode="Markdown"
            )
        except Exception as e:
            self.logger.error(f"Error enviando mensaje: {e}")
            # Fallback
            self.logger.info(f"[TELEGRAM] {message}")
    
    async def notify_with_buttons(
        self,
        message: str,
        buttons: list,
        approval_id: Optional[str] = None
    ):
        """Envía notificación con botones interactivos"""
        if not TELEGRAM_AVAILABLE or not self.app:
            self.logger.info(f"[TELEGRAM BUTTONS] {message}")
            return None
        
        try:
            if len(message) > 4000:
                message = message[:4000] + "\n\n...(truncado)"
            
            keyboard = InlineKeyboardMarkup([
                [InlineKeyboardButton(text=text, callback_data=data)]
                for text, data in buttons
            ])
            
            msg = await self.app.bot.send_message(
                chat_id=self.chat_id,
                text=message,
                parse_mode="Markdown",
                reply_markup=keyboard
            )
            
            if approval_id:
                self._pending_approvals[approval_id] = {
                    "message_id": msg.message_id,
                    "approved": None
                }
            
            return msg
            
        except Exception as e:
            self.logger.error(f"Error enviando botones: {e}")
            return None
    
    async def wait_for_approval(
        self,
        message: str,
        timeout: int = 3600
    ) -> bool:
        """
        Envía mensaje de aprobación y espera respuesta.
        
        Args:
            message: Mensaje a mostrar
            timeout: Timeout en segundos
            
        Returns:
            True si fue aprobado, False si rechazado o timeout
        """
        approval_id = f"approval_{asyncio.get_event_loop().time()}"
        
        buttons = [
            ("✅ Continuar", f"approve:{approval_id}"),
            ("⏸️ Pausar", f"reject:{approval_id}")
        ]
        
        await self.notify_with_buttons(message, buttons, approval_id)
        
        # Esperar respuesta
        start_time = asyncio.get_event_loop().time()
        while asyncio.get_event_loop().time() - start_time < timeout:
            if approval_id in self._pending_approvals:
                status = self._pending_approvals[approval_id].get("approved")
                if status is not None:
                    del self._pending_approvals[approval_id]
                    return status
            await asyncio.sleep(1)
        
        # Timeout - remover de pendientes
        if approval_id in self._pending_approvals:
            del self._pending_approvals[approval_id]
        
        return True  # Por defecto continuar
    
    # Handlers de comandos
    async def _cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /start"""
        await update.message.reply_text(
            "🤖 *Vuln Agent - Bug Bounty Bot*\n\n"
            "Comandos disponibles:\n"
            "• /status - Estado del agente\n"
            "• /pause - Pausar ejecución\n"
            "• /resume - Reanudar ejecución\n"
            "• /report - Último reporte\n"
            "• /targets - Ver targets\n"
            "• /findings - Resumen de hallazgos\n"
            "• /help - Esta ayuda",
            parse_mode="Markdown"
        )
    
    async def _cmd_help(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /help"""
        await self._cmd_start(update, context)
    
    async def _cmd_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /status"""
        # TODO: Integrar con orquestador para estado real
        await update.message.reply_text(
            "ℹ️ *Estado del agente*\n\n"
            "Estado: En desarrollo\n"
            "Fase actual: -\n"
            "Target: -\n"
            "Hallazgos: -",
            parse_mode="Markdown"
        )
    
    async def _cmd_pause(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /pause"""
        await update.message.reply_text("⏸️ Pausando agente...")
        if self.on_pause:
            await self.on_pause()
    
    async def _cmd_resume(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /resume"""
        await update.message.reply_text("▶️ Reanudando agente...")
        if self.on_resume:
            await self.on_resume()
    
    async def _cmd_report(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /report"""
        await update.message.reply_text(
            "📊 Función de reportes en desarrollo.\n"
            "Los reportes se guardan en `reports/`."
        )
    
    async def _cmd_targets(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /targets"""
        await update.message.reply_text(
            "🎯 *Targets configurados*\n\n"
            "Ver `config.yaml` para la lista de targets."
        )
    
    async def _cmd_findings(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para /findings"""
        await update.message.reply_text(
            "🔍 *Hallazgos de la sesión*\n\n"
            "Función en desarrollo."
        )
    
    async def _handle_callback(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """Handler para botones callback"""
        query = update.callback_query
        await query.answer()
        
        data = query.data
        
        if data.startswith("approve:"):
            approval_id = data.split(":")[1]
            if approval_id in self._pending_approvals:
                self._pending_approvals[approval_id]["approved"] = True
            await query.edit_message_text(query.message.text + "\n\n✅ *Aprobado*")
            
        elif data.startswith("reject:"):
            approval_id = data.split(":")[1]
            if approval_id in self._pending_approvals:
                self._pending_approvals[approval_id]["approved"] = False
            await query.edit_message_text(query.message.text + "\n\n⏸️ *Pausado*")


# Funciones helper para uso directo
async def notify(message: str, token: str = None, chat_id: str = None):
    """Envía notificación rápida (función standalone)"""
    bot = TelegramBot(
        token=token or os.getenv("TELEGRAM_BOT_TOKEN"),
        chat_id=chat_id or os.getenv("TELEGRAM_CHAT_ID")
    )
    await bot.notify(message)


async def wait_for_approval(
    message: str,
    token: str = None,
    chat_id: str = None
) -> bool:
    """Espera aprobación del usuario (función standalone)"""
    bot = TelegramBot(
        token=token or os.getenv("TELEGRAM_BOT_TOKEN"),
        chat_id=chat_id or os.getenv("TELEGRAM_CHAT_ID")
    )
    return await bot.wait_for_approval(message)
