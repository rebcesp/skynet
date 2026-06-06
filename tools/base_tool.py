"""
Clase base para todas las herramientas de pentest del agente.
Define la interfaz común que deben implementar todas las herramientas.
"""

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from loguru import logger


@dataclass
class ToolResult:
    """Resultado estandarizado de una herramienta"""
    tool_name: str
    target: str
    success: bool
    output: str
    error: Optional[str] = None
    metadata: Dict[str, Any] = None
    duration_seconds: float = 0.0
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class BaseTool(ABC):
    """
    Clase base abstracta para todas las herramientas de pentest.
    Las subclases deben implementar los métodos run() y get_info().
    """
    
    name: str = "base_tool"
    description: str = "Herramienta base"
    version: str = "1.0.0"
    
    # Flags para controlar comportamiento
    requires_root: bool = False
    timeout_seconds: int = 300
    
    def __init__(self):
        self.logger = logger.bind(tool=self.name)
    
    @abstractmethod
    async def run(self, target: str, **kwargs) -> ToolResult:
        """
        Ejecuta la herramienta contra el target.
        
        Args:
            target: URL, IP o dominio a escanear
            **kwargs: Parametros adicionales específicos de la herramienta
            
        Returns:
            ToolResult con el resultado estandarizado
        """
        pass
    
    def get_info(self) -> Dict[str, Any]:
        """Retorna información sobre la herramienta"""
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "requires_root": self.requires_root,
            "timeout": self.timeout_seconds
        }
    
    async def _run_command(
        self, 
        cmd: str, 
        timeout: Optional[int] = None,
        cwd: Optional[str] = None
    ) -> tuple:
        """
        Ejecuta un comando shell de forma segura.
        
        Args:
            cmd: Comando a ejecutar
            timeout: Timeout en segundos (usa self.timeout_seconds si no se especifica)
            cwd: Directorio de trabajo
            
        Returns:
            Tuple de (stdout, stderr, return_code)
        """
        timeout = timeout or self.timeout_seconds
        
        self.logger.debug(f"Ejecutando: {cmd}")
        
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd
            )
            
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=timeout
            )
            
            return (
                stdout.decode('utf-8', errors='ignore'),
                stderr.decode('utf-8', errors='ignore'),
                proc.returncode
            )
            
        except asyncio.TimeoutError:
            self.logger.warning(f"Timeout ejecutando {self.name}")
            try:
                proc.kill()
            except:
                pass
            return ("", f"Timeout después de {timeout}s", -1)
            
        except Exception as e:
            self.logger.error(f"Error ejecutando comando: {e}")
            return ("", str(e), -1)
    
    def _is_valid_target(self, target: str) -> bool:
        """
        Valida que el target sea seguro y válido.
        Previene comand injection básico.
        """
        # Lista negra de caracteres peligrosos
        dangerous = [';', '&', '|', '`', '$', '(', ')', '{', '}', '<', '>']
        
        for char in dangerous:
            if char in target:
                self.logger.warning(f"Caracter peligroso detectado en target: {char}")
                return False
        
        return True
