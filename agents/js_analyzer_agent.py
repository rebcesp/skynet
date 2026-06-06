"""
Agente de Análisis de JavaScript.
Busca endpoints ocultos, secrets, y lógica de autorización en JS bundles.
"""

import asyncio
import httpx
import re
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from urllib.parse import urljoin
from loguru import logger

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from ollama import chat
except ImportError:
    chat = None


@dataclass
class JSFinding:
    """Hallazgo en archivo JS"""
    file_url: str
    finding_type: str
    pattern_matched: str
    context: str = ""
    llm_analysis: str = ""
    priority: int = 0


class JSAnalyzerAgent:
    """
    Descarga y analiza archivos JS buscando:
    - Endpoints ocultos
    - API keys / tokens hardcodeados
    - Lógica de autorización bypasseable
    - Variables de entorno expuestas
    """
    
    # Patterns de detección
    PATTERNS = {
        "api_endpoints": [
            r'["\'](/api/v\d+[^"\']*)["\']',
            r'["\'](/internal/[^"\']*)["\']',
            r'["\'](/admin/[^"\']*)["\']',
            r'["\'](/v\d+/[^"\']*)["\']',
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.[a-z]+\(["\']([^"\']+)["\']',
            r'\.get\(["\']([^"\']+)["\']',
            r'\.post\(["\']([^"\']+)["\']',
            r'url:\s*["\']([^"\']+)["\']',
            r'path:\s*["\']([^"\']+)["\']',
            r'endpoint:\s*["\']([^"\']+)["\']',
        ],
        "secrets": [
            r'(?i)(api[_-]?key|secret|token|password|auth)["\s]*[:=]["\s]*["\']([^"\']{8,})["\']',
            r'(?i)bearer\s+([a-zA-Z0-9\-_\.]{20,})',
            r'(?i)aws[_-]?access[_-]?key[_-]?id["\s]*[=:]\s*["\']([^"\']+)["\']',
            r'(?i)aws[_-]?secret[_-]?access[_-]?key["\s]*[=:]\s*["\']([^"\']+)["\']',
            r'(?i)private[_-]?key["\s]*[=:]\s*["\']([^"\']{20,})["\']',
            r'(?i)(auth[_-]?token|access[_-]?token)["\s]*[=:]\s*["\']([^"\']{10,})["\']',
            r'ghp_[a-zA-Z0-9]{36}',  # GitHub personal access token
            r'glpat-[a-zA-Z0-9\-]{20}',  # GitLab token
            r'sk-[a-zA-Z0-9]{48}',  # OpenAI/Stripe key pattern
            r'AIza[0-9A-Za-z\-_]{35}',  # Google API key
        ],
        "sensitive_vars": [
            r'(?i)(user_?id|account|role|admin|debug|test|internal)',
            r'(?i)(is_?admin|is_?staff|is_?superuser)',
            r'(?i)(permission|authz|acl|rbac)',
        ],
        "env_vars": [
            r'process\.env\.(\w+)',
            r'import\.meta\.env\.(\w+)',
            r'REACT_APP_(\w+)',
            r'VUE_APP_(\w+)',
            r'NEXT_PUBLIC_(\w+)',
            r'NODE_ENV',
        ]
    }
    
    def __init__(
        self,
        ollama_model: str = "qwen2.5:32b",
        max_files: int = 50,
        timeout: int = 30
    ):
        self.logger = logger.bind(agent="js_analyzer")
        self.ollama_model = ollama_model
        self.max_files = max_files
        self.timeout = timeout
    
    async def analyze(self, base_url: str, js_files: List[str] = None) -> List[JSFinding]:
        """
        Analiza archivos JS del target.
        
        Args:
            base_url: URL base de la aplicación
            js_files: Lista opcional de URLs de archivos JS (si no se provee, se buscan)
        """
        self.logger.info(f"Iniciando análisis JS: {base_url}")
        
        findings = []
        
        # Si no se proveen archivos JS, buscarlos
        if not js_files:
            js_files = await self._find_js_files(base_url)
        
        # Limitar cantidad de archivos
        js_files = js_files[:self.max_files]
        
        self.logger.info(f"Analizando {len(js_files)} archivos JS")
        
        # Analizar cada archivo
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
            for js_url in js_files:
                try:
                    file_findings = await self._analyze_js_file(client, js_url)
                    findings.extend(file_findings)
                except Exception as e:
                    self.logger.debug(f"Error analizando {js_url}: {e}")
        
        # Priorizar findings
        findings.sort(key=lambda f: f.priority, reverse=True)
        
        self.logger.info(f"Análisis completado: {len(findings)} hallazgos")
        
        return findings
    
    async def _find_js_files(self, base_url: str) -> List[str]:
        """Descubre archivos JS en el target"""
        js_files = []
        
        try:
            async with httpx.AsyncClient(timeout=20, follow_redirects=True) as client:
                r = await client.get(base_url)
                
                if r.status_code == 200:
                    from bs4 import BeautifulSoup
                    soup = BeautifulSoup(r.text, 'lxml')
                    
                    for script in soup.find_all('script'):
                        src = script.get('src')
                        if src:
                            full_url = urljoin(base_url, src)
                            if full_url.endswith('.js'):
                                js_files.append(full_url)
        except Exception as e:
            self.logger.debug(f"Error buscando JS en {base_url}: {e}")
        
        return list(set(js_files))
    
    async def _analyze_js_file(
        self, 
        client: httpx.AsyncClient, 
        js_url: str
    ) -> List[JSFinding]:
        """Analiza un archivo JS individual"""
        findings = []
        
        try:
            r = await client.get(js_url)
            if r.status_code != 200:
                return findings
            
            content = r.text
            
            # No analizar archivos muy grandes (>2MB)
            if len(content) > 2_000_000:
                content = content[:2_000_000]
            
            # Extraer patterns
            raw_findings = self._extract_patterns(content)
            
            if raw_findings:
                # Análisis LLM si hay hallazgos
                llm_analysis = ""
                if chat:
                    llm_analysis = await self._llm_analyze(js_url, raw_findings, content[:3000])
                
                # Crear findings
                for finding_type, matches in raw_findings.items():
                    for match in matches[:5]:  # Limitar matches por tipo
                        priority = self._calculate_priority(finding_type, match, js_url)
                        
                        finding = JSFinding(
                            file_url=js_url,
                            finding_type=finding_type,
                            pattern_matched=match[:200],  # Truncar
                            context=content[max(0, content.find(match)-50):content.find(match)+len(match)+50],
                            llm_analysis=llm_analysis if finding_type == "secrets" else "",
                            priority=priority
                        )
                        findings.append(finding)
        
        except Exception as e:
            self.logger.debug(f"Error procesando {js_url}: {e}")
        
        return findings
    
    def _extract_patterns(self, content: str) -> Dict[str, List[str]]:
        """Extrae todos los patterns del contenido JS"""
        findings = {}
        
        for category, patterns in self.PATTERNS.items():
            matches = []
            for pattern in patterns:
                try:
                    for match in re.finditer(pattern, content, re.IGNORECASE):
                        match_str = match.group(0)
                        if match_str not in matches:  # Evitar duplicados
                            matches.append(match_str)
                except re.error:
                    continue
            
            if matches:
                findings[category] = matches[:20]  # Limitar
        
        return findings
    
    async def _llm_analyze(
        self, 
        js_url: str, 
        findings: Dict[str, List[str]], 
        snippet: str
    ) -> str:
        """Usa LLM para analizar hallazgos"""
        try:
            prompt = f"""
Analizá estos hallazgos de un archivo JavaScript de una aplicación web de bug bounty.

Archivo: {js_url}
Hallazgos automáticos: {findings}
Fragmento del código: {snippet[:2000]}

Identificá:
1. ¿Hay endpoints que merezcan testing manual de IDOR o auth bypass?
2. ¿Hay secrets reales o parecen placeholders?
3. ¿Qué hipótesis de vulnerabilidad generarías para investigar?
4. Priorizá por probabilidad de ser un bug válido pagado.

Sé específico y técnico. Máximo 300 palabras.
"""
            
            response = chat(
                model=self.ollama_model,
                messages=[
                    {
                        "role": "system",
                        "content": "Eres un experto en bug bounty con foco en análisis de JavaScript y APIs. Pensás como atacante creativo, no como scanner."
                    },
                    {"role": "user", "content": prompt}
                ]
            )
            
            return response['message']['content']
            
        except Exception as e:
            self.logger.debug(f"Error LLM: {e}")
            return ""
    
    def _calculate_priority(
        self, 
        finding_type: str, 
        match: str, 
        js_url: str
    ) -> int:
        """Calcula prioridad del hallazgo"""
        score = 0
        
        # Secrets tienen alta prioridad
        if finding_type == "secrets":
            score += 50
            
            # Detectar si parece un token real vs placeholder
            suspicious_patterns = ['example', 'test', 'demo', 'fake', '123456', 'abcdef']
            if any(p in match.lower() for p in suspicious_patterns):
                score -= 30  # Probable placeholder
            
            # Tokens largos son más interesantes
            if len(match) > 30:
                score += 10
        
        # API endpoints internos
        if finding_type == "api_endpoints":
            score += 20
            
            interesting_patterns = ['admin', 'internal', 'api/v', 'users', 'accounts']
            for pattern in interesting_patterns:
                if pattern in match.lower():
                    score += 15
        
        # Variables de entorno en JS bundle son críticas
        if finding_type == "env_vars":
            score += 40
        
        return score
