"""
Vuln Agent - Bug Bounty Agent
Punto de entrada principal del agente autónomo de bug bounty.

Uso:
    python main.py --target example.com --program "Bug Bounty Program"
    python main.py --config config.yaml
"""

import asyncio
import argparse
import os
import sys
from pathlib import Path
from typing import Optional

import yaml
from dotenv import load_dotenv
from loguru import logger

from orchestrator import BugBountyOrchestrator
from telegram_bot import TelegramBot


def setup_logging():
    """Configura logging con loguru"""
    # Crear directorio de logs
    os.makedirs("logs", exist_ok=True)
    
    # Configurar loguru
    logger.remove()
    logger.add(
        sys.stderr,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{extra}</cyan> | <level>{message}</level>",
        level="INFO"
    )
    logger.add(
        "logs/vuln_agent_{time:YYYY-MM-DD}.log",
        rotation="1 day",
        retention="7 days",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {extra} | {message}",
        level="DEBUG"
    )


def load_config(config_path: str = "config.yaml") -> dict:
    """Carga configuración desde YAML"""
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        return config or {}
    except FileNotFoundError:
        logger.warning(f"Archivo de configuración no encontrado: {config_path}")
        return {}
    except Exception as e:
        logger.error(f"Error cargando configuración: {e}")
        return {}


def load_env():
    """Carga variables de entorno"""
    env_path = Path(".env")
    if env_path.exists():
        load_dotenv()
        logger.info("Variables de entorno cargadas desde .env")
    else:
        logger.warning("Archivo .env no encontrado")


def get_telegram_config() -> tuple:
    """Obtiene configuración de Telegram desde env"""
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")
    
    if not token or token == "tu_token_aqui":
        logger.warning("TELEGRAM_BOT_TOKEN no configurado")
        return None, None
    
    if not chat_id or chat_id == "tu_chat_id_aqui":
        logger.warning("TELEGRAM_CHAT_ID no configurado")
        return None, None
    
    return token, chat_id


async def main():
    """Función principal"""
    parser = argparse.ArgumentParser(
        description="Vuln Agent - Bug Bounty Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
    # Target único
    python main.py --target example.com --program "HackerOne Program"
    
    # Usando configuración YAML
    python main.py --config mi_config.yaml
    
    # Modo silencioso (sin aprobaciones)
    python main.py --target example.com --program "Test" --no-approval
        """
    )
    
    parser.add_argument(
        "--target",
        help="Target principal (dominio o URL)"
    )
    parser.add_argument(
        "--program",
        help="Nombre del programa de bug bounty"
    )
    parser.add_argument(
        "--scope",
        nargs="+",
        help="Patrones de scope (ej: *.example.com api.example.com)"
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Ruta al archivo de configuración (default: config.yaml)"
    )
    parser.add_argument(
        "--no-approval",
        action="store_true",
        help="No requerir aprobaciones entre fases"
    )
    parser.add_argument(
        "--no-telegram",
        action="store_true",
        help="Deshabilitar notificaciones de Telegram"
    )
    
    args = parser.parse_args()
    
    # Setup
    setup_logging()
    load_env()
    
    logger.info("=" * 50)
    logger.info("Vuln Agent - Bug Bounty Agent")
    logger.info("=" * 50)
    
    # Cargar configuración
    config = load_config(args.config)
    
    # Determinar target y programa
    target = args.target or (config.get("targets", [None])[0])
    program = args.program or "Default Program"
    scope = args.scope or config.get("targets", [])
    
    if not target:
        logger.error("No se especificó target. Usa --target o define en config.yaml")
        sys.exit(1)
    
    logger.info(f"Target: {target}")
    logger.info(f"Programa: {program}")
    logger.info(f"Scope: {scope}")
    
    # Override config con args
    if args.no_approval:
        config["require_approval"] = False
    if args.no_telegram:
        config["notifications", {}]["telegram"] = False
    
    # Inicializar Telegram Bot
    telegram_bot: Optional[TelegramBot] = None
    telegram_callback = None
    approval_callback = None
    
    if not args.no_telegram and config.get("notifications", {}).get("telegram", True):
        token, chat_id = get_telegram_config()
        if token and chat_id:
            telegram_bot = TelegramBot(token=token, chat_id=chat_id)
            await telegram_bot.start()
            
            # Configurar callbacks
            telegram_callback = telegram_bot.notify
            approval_callback = telegram_bot.wait_for_approval
            
            logger.info("Bot de Telegram inicializado")
        else:
            logger.warning("Telegram no configurado correctamente")
    
    try:
        # Crear orquestador
        orchestrator = BugBountyOrchestrator(
            target=target,
            scope=scope,
            program_name=program,
            config=config,
            telegram_callback=telegram_callback,
            approval_callback=approval_callback
        )
        
        # Ejecutar sesión
        logger.info("Iniciando sesión de bug bounty...")
        result = await orchestrator.run()
        
        logger.info("=" * 50)
        logger.info("Sesión completada")
        logger.info(f"Errores: {len(result.errors)}")
        logger.info(f"Hipótesis generadas: {len(result.hypotheses)}")
        logger.info(f"Hallazgos JS: {len(result.js_findings)}")
        logger.info("=" * 50)
        
        # Reporte final
        if telegram_callback:
            await telegram_callback(
                f"🏁 *Sesión finalizada*\n"
                f"Programa: `{program}`\n"
                f"Hipótesis: `{len(result.hypotheses)}`\n"
                f"Hallazgos JS: `{len(result.js_findings)}`\n"
                f"Errores: `{len(result.errors)}`\n\n"
                f"Reporte guardado en `reports/`"
            )
        
    except KeyboardInterrupt:
        logger.info("Sesión interrumpida por el usuario")
        if telegram_callback:
            await telegram_callback("⏹️ *Sesión interrumpida por el usuario*")
    
    except Exception as e:
        logger.exception("Error en ejecución principal")
        if telegram_callback:
            await telegram_callback(f"❌ *Error crítico*: {str(e)[:200]}")
        sys.exit(1)
    
    finally:
        # Detener bot
        if telegram_bot:
            await telegram_bot.stop()
        
        logger.info("Agente finalizado")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nInterrumpido por el usuario")
        sys.exit(0)
