"""
Herramienta de probing HTTP con httpx.
"""

from typing import Any, Dict, List, Optional
from .base_tool import BaseTool, ToolResult
import os


class HttpxTool(BaseTool):
    """
    Wrapper para ProjectDiscovery httpx.
    """
    
    name = "httpx"
    description = "Probing HTTP rápido y fingerprinting"
    version = "1.0.0"
    timeout_seconds = 300
    
    def __init__(self, use_wsl: bool = True, wsl_distro: str = "Ubuntu"):
        super().__init__()
        self.use_wsl = use_wsl and os.name == 'nt'
        self.wsl_distro = wsl_distro
    
    async def run(
        self,
        targets: List[str],
        follow_redirects: bool = True,
        status_code: bool = True,
        title: bool = True,
        tech_detect: bool = True,
        **kwargs
    ) -> ToolResult:
        """
        Ejecuta httpx contra múltiples targets.
        
        Args:
            targets: Lista de URLs o dominios
            follow_redirects: Seguir redirecciones
            status_code: Mostrar status code
            title: Extraer título de página
            tech_detect: Detectar tecnologías
        """
        if not targets:
            return ToolResult(
                tool_name=self.name,
                target="",
                success=False,
                output="",
                error="No hay targets proporcionados"
            )
        
        # Crear archivo temporal con targets
        targets_str = '\n'.join(targets)
        
        if self.use_wsl:
            # Escribir a archivo temporal en WSL
            temp_file = f"/tmp/httpx_targets_{hash(targets_str) % 10000}.txt"
            write_cmd = f"echo '{targets_str}' | wsl -d {self.wsl_distro} tee {temp_file}"
            await self._run_command(write_cmd)
            
            flags = "-silent"
            if follow_redirects:
                flags += " -fr"
            if status_code:
                flags += " -sc"
            if title:
                flags += " -title"
            if tech_detect:
                flags += " -tech-detect"
            
            cmd = f'wsl -d {self.wsl_distro} httpx -l {temp_file} {flags}'
        else:
            import tempfile
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
                f.write(targets_str)
                temp_file = f.name
            
            flags = "-silent"
            if follow_redirects:
                flags += " -fr"
            if status_code:
                flags += " -sc"
            if title:
                flags += " -title"
            if tech_detect:
                flags += " -tech-detect"
            
            cmd = f'httpx -l {temp_file} {flags}'
        
        self.logger.info(f"Probing {len(targets)} targets con httpx")
        
        stdout, stderr, returncode = await self._run_command(cmd, timeout=300)
        
        # Parsear resultados
        results = self._parse_results(stdout)
        
        return ToolResult(
            tool_name=self.name,
            target=f"{len(targets)} hosts",
            success=returncode == 0,
            output=stdout,
            error=stderr if returncode != 0 else None,
            metadata=results
        )
    
    def _parse_results(self, output: str) -> Dict[str, Any]:
        """Parsea resultados de httpx"""
        alive_hosts = []
        technologies = set()
        
        for line in output.split('\n'):
            if not line.strip():
                continue
            
            alive_hosts.append(line.strip())
            
            # Extraer tecnologías si están presentes
            if '[' in line and ']' in line:
                parts = line.split('[')
                for part in parts[1:]:
                    tech = part.split(']')[0].strip()
                    if tech and tech not in ['200', '301', '302', '404']:
                        technologies.add(tech)
        
        return {
            "alive_count": len(alive_hosts),
            "hosts": alive_hosts[:200],
            "technologies": list(technologies)
        }
