"""
Herramienta de escaneo de red con nmap.
Soporta ejecución en Windows nativo o WSL2.
"""

import asyncio
from typing import Any, Dict, Optional
from .base_tool import BaseTool, ToolResult
from loguru import logger
import os


class NmapTool(BaseTool):
    """
    Wrapper para nmap con soporte WSL2.
    """
    
    name = "nmap"
    description = "Escaneo de puertos y servicios con nmap"
    version = "1.0.0"
    requires_root = False
    timeout_seconds = 600
    
    def __init__(self, use_wsl: bool = True, wsl_distro: str = "Ubuntu"):
        super().__init__()
        self.use_wsl = use_wsl and os.name == 'nt'
        self.wsl_distro = wsl_distro
        self._check_nmap()
    
    def _check_nmap(self):
        """Verifica que nmap esté disponible"""
        # TODO: Implementar check real
        pass
    
    async def run(
        self, 
        target: str, 
        flags: Optional[str] = None,
        ports: Optional[str] = None,
        **kwargs
    ) -> ToolResult:
        """
        Ejecuta nmap contra el target.
        
        Args:
            target: IP o dominio a escanear
            flags: Flags personalizados de nmap
            ports: Rango de puertos (ej: "80,443,8080" o "1-65535")
        """
        if not self._is_valid_target(target):
            return ToolResult(
                tool_name=self.name,
                target=target,
                success=False,
                output="",
                error="Target contiene caracteres no válidos"
            )
        
        # Construir comando
        default_flags = "-sV -sC --open"
        flags = flags or default_flags
        
        port_arg = f"-p {ports}" if ports else ""
        
        if self.use_wsl:
            # Ejecutar via WSL2
            cmd = f'wsl -d {self.wsl_distro} nmap {flags} {port_arg} {target}'
        else:
            cmd = f'nmap {flags} {port_arg} {target}'
        
        self.logger.info(f"Iniciando escaneo nmap: {target}")
        
        stdout, stderr, returncode = await self._run_command(cmd, timeout=600)
        
        success = returncode == 0 or "open" in stdout.lower()
        
        # Extraer metadata
        metadata = self._parse_output(stdout)
        
        return ToolResult(
            tool_name=self.name,
            target=target,
            success=success,
            output=stdout,
            error=stderr if stderr and returncode != 0 else None,
            metadata=metadata
        )
    
    def _parse_output(self, output: str) -> Dict[str, Any]:
        """Parsea la salida de nmap para extraer info estructurada"""
        metadata = {
            "ports": [],
            "services": [],
            "os_guess": None
        }
        
        lines = output.split('\n')
        for line in lines:
            # Parsear líneas de puertos
            if '/tcp' in line and 'open' in line:
                parts = line.split()
                if len(parts) >= 3:
                    port = parts[0].split('/')[0]
                    state = parts[1]
                    service = parts[2]
                    metadata["ports"].append({
                        "port": port,
                        "state": state,
                        "service": service
                    })
                    metadata["services"].append(service)
            
            # OS detection
            if 'OS details:' in line:
                metadata["os_guess"] = line.split('OS details:')[1].strip()
            elif 'Aggressive OS guesses:' in line:
                metadata["os_guess"] = line.split('Aggressive OS guesses:')[1].strip()
        
        return metadata
