"""
Herramienta de enumeración de subdominios con subfinder.
"""

from typing import Any, Dict, Optional
from .base_tool import BaseTool, ToolResult
import os


class SubfinderTool(BaseTool):
    """
    Wrapper para ProjectDiscovery subfinder.
    """
    
    name = "subfinder"
    description = "Enumeración pasiva de subdominios"
    version = "1.0.0"
    timeout_seconds = 300
    
    def __init__(self, use_wsl: bool = True, wsl_distro: str = "Ubuntu"):
        super().__init__()
        self.use_wsl = use_wsl and os.name == 'nt'
        self.wsl_distro = wsl_distro
    
    async def run(
        self,
        domain: str,
        recursive: bool = False,
        all_sources: bool = False,
        **kwargs
    ) -> ToolResult:
        """
        Ejecuta subfinder para enumerar subdominios.
        
        Args:
            domain: Dominio base (ej: example.com)
            recursive: Enumeración recursiva
            all_sources: Usar todas las fuentes (más lento)
        """
        if not self._is_valid_target(domain):
            return ToolResult(
                tool_name=self.name,
                target=domain,
                success=False,
                output="",
                error="Dominio inválido"
            )
        
        # Limpiar dominio
        domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
        
        flags = "-silent"
        if recursive:
            flags += " -recursive"
        if all_sources:
            flags += " -all"
        
        if self.use_wsl:
            cmd = f'wsl -d {self.wsl_distro} subfinder -d {domain} {flags}'
        else:
            cmd = f'subfinder -d {domain} {flags}'
        
        self.logger.info(f"Enumerando subdominios: {domain}")
        
        stdout, stderr, returncode = await self._run_command(cmd, timeout=300)
        
        # Parsear subdominios
        subdomains = [s.strip() for s in stdout.split('\n') if s.strip()]
        
        metadata = {
            "count": len(subdomains),
            "subdomains": subdomains[:500],  # Limitar para no saturar
            "domain": domain
        }
        
        return ToolResult(
            tool_name=self.name,
            target=domain,
            success=returncode == 0 and len(subdomains) > 0,
            output=stdout,
            error=stderr if returncode != 0 and not subdomains else None,
            metadata=metadata
        )
