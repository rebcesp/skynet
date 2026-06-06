"""
Agente Crawler Inteligente con análisis de contexto LLM.
"""

import asyncio
import httpx
import re
from typing import Any, Dict, List, Set, Optional
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from loguru import logger

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from ollama import chat
except ImportError:
    chat = None


@dataclass
class Endpoint:
    """Representa un endpoint descubierto"""
    url: str
    method: str = "GET"
    parameters: List[str] = field(default_factory=list)
    forms: List[Dict] = field(default_factory=list)
    context: str = ""
    source: str = "crawl"


@dataclass
class CrawlResult:
    """Resultado del crawling"""
    base_url: str
    endpoints: List[Endpoint] = field(default_factory=list)
    forms: List[Dict] = field(default_factory=list)
    js_files: List[str] = field(default_factory=list)
    app_model: str = ""
    context_clues: List[str] = field(default_factory=list)


class IntelligentCrawler:
    """
    Crawler que no solo sigue links — entiende el contexto
    de la aplicación para el LLM.
    """
    
    def __init__(
        self,
        ollama_model: str = "qwen2.5:32b",
        max_depth: int = 3,
        max_pages: int = 50,
        respect_robots: bool = False
    ):
        self.logger = logger.bind(agent="crawler")
        self.ollama_model = ollama_model
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.respect_robots = respect_robots
        
        # Patterns para extraer endpoints de JS
        self.js_endpoint_patterns = [
            r'["\'](/api/[^"\'\s]+)["\']',
            r'["\'](/v\d+/[^"\'\s]+)["\']',
            r'["\'](/internal/[^"\'\s]+)["\']',
            r'["\'](/admin/[^"\'\s]+)["\']',
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.[a-z]+\(["\']([^"\']+)["\']',
            r'\.get\(["\']([^"\']+)["\']',
            r'\.post\(["\']([^"\']+)["\']',
            r'url:\s*["\']([^"\']+)["\']',
            r'path:\s*["\']([^"\']+)["\']',
            r'href:\s*["\']([^"\']+)["\']',
        ]
    
    async def crawl(self, base_url: str) -> CrawlResult:
        """
        Crawl inteligente con análisis de contexto.
        
        Args:
            base_url: URL base de la aplicación
        """
        self.logger.info(f"Iniciando crawl: {base_url}")
        
        visited: Set[str] = set()
        endpoints: List[Endpoint] = []
        forms: List[Dict] = []
        js_files: List[str] = []
        context_clues: List[str] = []
        
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=15,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            }
        ) as client:
            
            await self._crawl_recursive(
                client, base_url, base_url,
                visited, endpoints, forms, js_files, context_clues,
                current_depth=0
            )
        
        # Construir modelo de la app con LLM
        app_model = await self._build_app_model(
            base_url, endpoints, forms, context_clues
        )
        
        result = CrawlResult(
            base_url=base_url,
            endpoints=endpoints,
            forms=forms,
            js_files=js_files,
            app_model=app_model,
            context_clues=context_clues
        )
        
        self.logger.info(
            f"Crawl completado: {len(endpoints)} endpoints, "
            f"{len(js_files)} archivos JS"
        )
        
        return result
    
    async def _crawl_recursive(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        current_url: str,
        visited: Set[str],
        endpoints: List[Endpoint],
        forms: List[Dict],
        js_files: List[str],
        context_clues: List[str],
        current_depth: int
    ):
        """Crawl recursivo con límite de profundidad"""
        
        if current_depth > self.max_depth:
            return
        
        if len(visited) >= self.max_pages:
            return
        
        # Normalizar URL
        parsed_current = urlparse(current_url)
        normalized_url = f"{parsed_current.scheme}://{parsed_current.netloc}{parsed_current.path}"
        
        if normalized_url in visited:
            return
        
        visited.add(normalized_url)
        
        try:
            r = await client.get(current_url)
            
            if 'text/html' not in r.headers.get('content-type', ''):
                return
            
            soup = BeautifulSoup(r.text, 'lxml')
            
            # Extraer forms
            page_forms = self._extract_forms(soup, current_url)
            forms.extend(page_forms)
            
            # Extraer endpoints de links
            links = self._extract_links(soup, base_url)
            
            # Extraer archivos JS
            page_js = self._extract_js_files(soup, base_url)
            js_files.extend(page_js)
            
            # Extraer clues de contexto
            clues = self._extract_context_clues(soup, r.text, current_url)
            context_clues.extend(clues)
            
            # Crear endpoint para URL actual
            endpoint = Endpoint(
                url=current_url,
                method="GET",
                source="crawl"
            )
            endpoints.append(endpoint)
            
            # Seguir links (solo del mismo dominio)
            base_domain = urlparse(base_url).netloc
            for link in links[:20]:  # Limitar links por página
                link_domain = urlparse(link).netloc
                if link_domain == base_domain and link not in visited:
                    await self._crawl_recursive(
                        client, base_url, link,
                        visited, endpoints, forms, js_files, context_clues,
                        current_depth + 1
                    )
                    
        except Exception as e:
            self.logger.debug(f"Error crawling {current_url}: {e}")
    
    def _extract_links(self, soup: BeautifulSoup, base_url: str) -> List[str]:
        """Extrae links de la página"""
        links = []
        for tag in soup.find_all(['a', 'link']):
            href = tag.get('href')
            if href:
                full_url = urljoin(base_url, href)
                # Solo URLs HTTP/HTTPS
                if full_url.startswith(('http://', 'https://')):
                    links.append(full_url)
        return list(set(links))
    
    def _extract_js_files(self, soup: BeautifulSoup, base_url: str) -> List[str]:
        """Extrae archivos JavaScript"""
        js_files = []
        for tag in soup.find_all('script'):
            src = tag.get('src')
            if src:
                full_url = urljoin(base_url, src)
                if full_url.endswith('.js'):
                    js_files.append(full_url)
        return list(set(js_files))
    
    def _extract_forms(self, soup: BeautifulSoup, page_url: str) -> List[Dict]:
        """Extrae formularios de la página"""
        forms = []
        for form in soup.find_all('form'):
            form_data = {
                "action": urljoin(page_url, form.get('action', '')),
                "method": form.get('method', 'GET').upper(),
                "inputs": []
            }
            
            for input_tag in form.find_all(['input', 'textarea', 'select']):
                input_data = {
                    "name": input_tag.get('name', ''),
                    "type": input_tag.get('type', 'text'),
                    "required": input_tag.get('required') is not None
                }
                if input_data["name"]:
                    form_data["inputs"].append(input_data)
            
            forms.append(form_data)
        return forms
    
    def _extract_context_clues(
        self, 
        soup: BeautifulSoup, 
        html: str, 
        url: str
    ) -> List[str]:
        """Extrae pistas sobre el tipo de aplicación"""
        clues = []
        
        # Título
        title = soup.find('title')
        if title:
            clues.append(f"title:{title.get_text(strip=True)}")
        
        # Meta descripción
        meta_desc = soup.find('meta', attrs={'name': 'description'})
        if meta_desc:
            clues.append(f"description:{meta_desc.get('content', '')}")
        
        # Tecnologías comunes
        tech_indicators = {
            'react': ['react', '__REACT__', 'data-reactroot'],
            'angular': ['ng-', 'angular', 'ng-app'],
            'vue': ['vue', 'v-', '__VUE__'],
            'wordpress': ['wp-content', 'wp-includes', 'wordpress'],
            'drupal': ['drupal', 'sites/default'],
            'shopify': ['shopify', 'myshopify'],
            'aws': ['amazonaws', 's3.amazonaws'],
        }
        
        html_lower = html.lower()
        for tech, indicators in tech_indicators.items():
            if any(ind in html_lower for ind in indicators):
                clues.append(f"tech:{tech}")
        
        return clues
    
    async def _build_app_model(
        self,
        url: str,
        endpoints: List[Endpoint],
        forms: List[Dict],
        context_clues: List[str]
    ) -> str:
        """
        Usa el LLM para construir un modelo mental de la app.
        """
        if not chat:
            return "LLM no disponible - análisis manual requerido"
        
        try:
            # Preparar datos para el prompt
            endpoint_urls = [e.url for e in endpoints[:30]]
            form_summary = [
                f"{f['method']} {f['action']} ({len(f['inputs'])} inputs)"
                for f in forms[:10]
            ]
            
            prompt = f"""
Analizá esta aplicación web desde la perspectiva de un bug bounty hunter.

URL base: {url}
Endpoints encontrados ({len(endpoints)}): {endpoint_urls}
Formularios ({len(forms)}): {form_summary}
Pistas de contexto: {context_clues[:15]}

Construí un modelo mental de esta aplicación:
1. ¿Qué tipo de aplicación es? (e-commerce, SaaS, fintech, social...)
2. ¿Qué funcionalidades críticas tiene? (pagos, usuarios, archivos, mensajes...)
3. ¿Dónde esperarías encontrar vulnerabilidades de alto impacto?
4. ¿Qué flujos de negocio merecen testing especial?
5. ¿Qué tecnologías detectás? (framework, DB probable, cloud...)

Sé conciso pero técnico. Este análisis guiará los agentes de testing.
"""
            
            response = chat(
                model=self.ollama_model,
                messages=[
                    {
                        "role": "system",
                        "content": "Eres un reconocimiento experto en bug bounty. Analizás apps web para entender su arquitectura y atacar los puntos más valiosos."
                    },
                    {"role": "user", "content": prompt}
                ]
            )
            
            return response['message']['content']
            
        except Exception as e:
            self.logger.error(f"Error en LLM: {e}")
            return f"Error generando modelo: {str(e)}"
