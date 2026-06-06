"""
Herramienta de detección de vulnerabilidades con Nuclei.
"""

from typing import Any, Dict, List, Optional
from .base_tool import BaseTool, ToolResult
import os


class NucleiTool(BaseTool):
    """
    Wrapper para ProjectDiscovery Nuclei.
    """
    
    name = "nuclei"
    description = "Escaneo de vulnerabilidades con templates de Nuclei"
    version = "1.0.0"
    timeout_seconds = 1800
    
    def __init__(self, use_wsl: bool = True, wsl_distro: str = "Ubuntu"):
        super().__init__()
        self.use_wsl = use_wsl and os.name == 'nt'
        self.wsl_distro = wsl_distro
    
    async def run(
        self,
        target: str,
        severity: Optional[List[str]] = None,
        templates: Optional[List[str]] = None,
        rate_limit: int = 100,
        **kwargs
    ) -> ToolResult:
        """
        Ejecuta Nuclei contra el target.
        
        Args:
            target: URL a escanear
            severity: Lista de severidades [critical, high, medium, low, info]
            templates: Lista de templates específicos
            rate_limit: Requests por segundo
        """
        if not self._is_valid_target(target):
            return ToolResult(
                tool_name=self.name,
                target=target,
                success=False,
                output="",
                error="Target inválido"
            )
        
        # Asegurar URL completa
        if not target.startswith(('http://', 'https://')):
            target = f"http://{target}"
        
        # Construir flags
        severity_filter = ""
        if severity:
            severity_filter = f"-severity {','.join(severity)}"
        
        template_filter = ""
        if templates:
            template_paths = ','.join(templates)
            template_filter = f"-t {template_paths}"
        
        # Output JSON para parsing
        output_file = f"/tmp/nuclei_{target.replace('://', '_').replace('/', '_')}.json"
        
        if self.use_wsl:
            cmd = (
                f'wsl -d {self.wsl_distro} nuclei -u {target} '
                f'{severity_filter} {template_filter} '
                f'-rate-limit {rate_limit} '
                f'-json -o {output_file} '
                f'-silent'
            )
        else:
            cmd = (
                f'nuclei -u {target} '
                f'{severity_filter} {template_filter} '
                f'-rate-limit {rate_limit} '
                f'-json -o {output_file} '
                f'-silent'
            )
        
        self.logger.info(f"Iniciando escaneo Nuclei: {target}")
        
        stdout, stderr, returncode = await self._run_command(cmd, timeout=1800)
        
        # Leer archivo de output si existe
        output_data = ""
        if self.use_wsl:
            read_cmd = f'wsl -d {self.wsl_distro} cat {output_file} 2>/dev/null || echo ""'
            output_data, _, _ = await self._run_command(read_cmd)
        else:
            try:
                if os.path.exists(output_file.replace('/tmp/', '/tmp/')):
                    with open(output_file, 'r') as f:
                        output_data = f.read()
            except:
                pass
        
        # Parsear findings
        metadata = self._parse_findings(output_data or stdout)
        
        return ToolResult(
            tool_name=self.name,
            target=target,
            success=returncode == 0,
            output=output_data or stdout,
            error=stderr if returncode != 0 else None,
            metadata=metadata
        )
    
    def _parse_findings(self, output: str) -> Dict[str, Any]:
        """Parsea findings de Nuclei"""
        import json
        
        findings = []
        lines = output.strip().split('\n')
        
        for line in lines:
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                findings.append({
                    "template": data.get("template-id", "unknown"),
                    "severity": data.get("info", {}).get("severity", "unknown"),
                    "name": data.get("info", {}).get("name", "unknown"),
                    "matched": data.get("matched-at", ""),
                    "description": data.get("info", {}).get("description", "")
                })
            except:
                pass
        
        return {
            "findings_count": len(findings),
            "findings": findings,
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"])
        }
