"""
Agente de Lógica de Negocio e IDOR Hunting.
Genera hipótesis de ataque basadas en lógica de negocio.
"""

from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from loguru import logger

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from ollama import chat
except ImportError:
    chat = None


@dataclass
class Hypothesis:
    """Hipótesis de ataque"""
    endpoint: Dict[str, Any]
    hypothesis_text: str
    attack_type: str  # IDOR, race_condition, privesc, logic_bypass, etc
    priority: int
    probability: str  # alta, media, baja
    impact: str
    verification_steps: List[str] = field(default_factory=list)


class BusinessLogicAgent:
    """
    Razona sobre la lógica de negocio de la app.
    No ejecuta payloads genéricos — genera hipótesis específicas.
    """
    
    # Keywords que indican alta probabilidad de bugs de lógica
    HIGH_VALUE_KEYWORDS = [
        "admin", "user", "account", "payment", "transfer",
        "delete", "export", "import", "reset", "token",
        "webhook", "api/v", "internal", "debug", "config",
        "subscription", "billing", "invoice", "order",
        "permission", "role", "access", "authorize",
        "upgrade", "downgrade", "cancel", "refund",
        "invite", "member", "team", "organization",
        "file", "upload", "download", "document"
    ]
    
    # Métodos HTTP de alto riesgo
    DANGEROUS_METHODS = ["DELETE", "PUT", "PATCH", "POST"]
    
    def __init__(
        self,
        ollama_model: str = "qwen2.5:32b",
        max_hypotheses: int = 20
    ):
        self.logger = logger.bind(agent="logic")
        self.ollama_model = ollama_model
        self.max_hypotheses = max_hypotheses
    
    async def analyze_endpoints(
        self,
        endpoints: List[Dict[str, Any]],
        app_context: str
    ) -> List[Hypothesis]:
        """
        Analiza endpoints y genera hipótesis de ataque.
        
        Args:
            endpoints: Lista de endpoints descubiertos
            app_context: Contexto/modelo de la aplicación del crawler
        """
        self.logger.info(f"Generando hipótesis para {len(endpoints)} endpoints")
        
        hypotheses = []
        
        # Scorear y priorizar endpoints
        scored_endpoints = [
            (ep, self._score_endpoint(ep))
            for ep in endpoints
        ]
        scored_endpoints.sort(key=lambda x: x[1], reverse=True)
        
        # Tomar los top N endpoints más prometedores
        top_endpoints = scored_endpoints[:self.max_hypotheses]
        
        # Generar hipótesis para cada endpoint
        for endpoint, base_score in top_endpoints:
            try:
                hypothesis = await self._generate_hypothesis(
                    endpoint, app_context, base_score
                )
                if hypothesis:
                    hypotheses.append(hypothesis)
            except Exception as e:
                self.logger.debug(f"Error generando hipótesis: {e}")
        
        # Ordenar por prioridad
        hypotheses.sort(key=lambda h: h.priority, reverse=True)
        
        self.logger.info(f"Generadas {len(hypotheses)} hipótesis")
        
        return hypotheses
    
    def _score_endpoint(self, endpoint: Dict[str, Any]) -> int:
        """Score heurístico para priorizar endpoints"""
        score = 0
        url = endpoint.get("url", "").lower()
        method = endpoint.get("method", "GET").upper()
        
        # Keywords de alto valor
        for keyword in self.HIGH_VALUE_KEYWORDS:
            if keyword in url:
                score += 10
        
        # Métodos peligrosos
        if method in self.DANGEROUS_METHODS:
            score += 15
        
        # Path parameters (indican acceso a recursos específicos)
        if any(char in url for char in ["{", "}", ":", "@"]):
            score += 20
        
        # Patrones de IDOR comunes
        idor_patterns = [
            r'/\d+',  # IDs numéricos
            r'/[a-f0-9]{8,}',  # UUIDs
            r'/user/', r'/users/',
            r'/account/', r'/accounts/',
            r'/order/', r'/orders/',
            r'/file/', r'/files/',
        ]
        import re
        for pattern in idor_patterns:
            if re.search(pattern, url):
                score += 25
        
        return score
    
    async def _generate_hypothesis(
        self,
        endpoint: Dict[str, Any],
        app_context: str,
        base_score: int
    ) -> Optional[Hypothesis]:
        """Genera hipótesis de ataque usando LLM"""
        
        if not chat:
            # Fallback sin LLM
            return self._generate_fallback_hypothesis(endpoint, base_score)
        
        try:
            prompt = f"""
Eres un bug bounty hunter experto en lógica de negocio.

Contexto de la aplicación:
{app_context[:1500]}

Endpoint a analizar:
URL: {endpoint.get("url", "N/A")}
Método: {endpoint.get("method", "GET")}
Parámetros: {endpoint.get("parameters", [])}
Formularios: {endpoint.get("forms", [])}

Generá UNA hipótesis de ataque específica para este endpoint.

Pensá en:
1. IDOR: ¿Se puede acceder a recursos de otros usuarios cambiando IDs?
2. Race conditions: ¿Hay operaciones con estado inconsistente posible?
3. Privilege escalation: ¿Parámetros de rol o permisos manipulables?
4. Business logic bypass: ¿Saltear pasos de un flujo (pago, verificación)?
5. Mass assignment: ¿Acepta parámetros extra no documentados?

Respondé en este formato exacto:
TIPO: [tipo de ataque]
PROBABILIDAD: [alta/media/baja]
IMPACTO: [crítico/alto/medio/bajo]
HIPOTESIS: [descripción técnica de la hipótesis]
VERIFICACION: [pasos concretos para verificar]
"""
            
            response = chat(
                model=self.ollama_model,
                messages=[
                    {
                        "role": "system",
                        "content": "Eres un bug bounty hunter top 100 en HackerOne. Tu especialidad es lógica de negocio e IDORs complejos. Generás hipótesis accionables, no genéricas."
                    },
                    {"role": "user", "content": prompt}
                ]
            )
            
            content = response['message']['content']
            
            # Parsear respuesta
            parsed = self._parse_llm_response(content, endpoint)
            
            return Hypothesis(
                endpoint=endpoint,
                hypothesis_text=parsed.get("hypothesis", content),
                attack_type=parsed.get("type", "unknown"),
                priority=self._calculate_priority(
                    parsed.get("probability", "media"),
                    parsed.get("impact", "medio"),
                    base_score
                ),
                probability=parsed.get("probability", "media"),
                impact=parsed.get("impact", "medio"),
                verification_steps=parsed.get("verification", [])
            )
            
        except Exception as e:
            self.logger.debug(f"Error LLM: {e}")
            return self._generate_fallback_hypothesis(endpoint, base_score)
    
    def _parse_llm_response(self, content: str, endpoint: Dict) -> Dict[str, Any]:
        """Parsea la respuesta del LLM"""
        result = {}
        
        lines = content.split('\n')
        for line in lines:
            line = line.strip()
            if line.startswith('TIPO:'):
                result["type"] = line.replace('TIPO:', '').strip().lower()
            elif line.startswith('PROBABILIDAD:'):
                result["probability"] = line.replace('PROBABILIDAD:', '').strip().lower()
            elif line.startswith('IMPACTO:'):
                result["impact"] = line.replace('IMPACTO:', '').strip().lower()
            elif line.startswith('HIPOTESIS:'):
                result["hypothesis"] = line.replace('HIPOTESIS:', '').strip()
            elif line.startswith('VERIFICACION:'):
                result["verification"] = [line.replace('VERIFICACION:', '').strip()]
        
        # Si no se parseó hipótesis, usar todo el contenido
        if "hypothesis" not in result:
            result["hypothesis"] = content
        
        return result
    
    def _generate_fallback_hypothesis(
        self,
        endpoint: Dict[str, Any],
        base_score: int
    ) -> Hypothesis:
        """Hipótesis de respaldo sin LLM"""
        url = endpoint.get("url", "")
        method = endpoint.get("method", "GET")
        
        # Determinar tipo de ataque más probable basado en URL
        attack_type = "id"
        if "admin" in url.lower():
            attack_type = "privilege_escalation"
        elif any(x in url.lower() for x in ["payment", "order", "transfer"]):
            attack_type = "business_logic"
        elif "delete" in url.lower() or method == "DELETE":
            attack_type = "idor"
        
        return Hypothesis(
            endpoint=endpoint,
            hypothesis_text=f"Probar manipulación de IDs en {url}",
            attack_type=attack_type,
            priority=base_score,
            probability="media",
            impact="alto" if base_score > 50 else "medio",
            verification_steps=[
                f"1. Interceptar request a {url}",
                f"2. Modificar IDs en parámetros",
                f"3. Verificar acceso a recursos de otros usuarios"
            ]
        )
    
    def _calculate_priority(
        self,
        probability: str,
        impact: str,
        base_score: int
    ) -> int:
        """Calcula prioridad final"""
        prob_multiplier = {
            "alta": 2.0,
            "media": 1.0,
            "baja": 0.5
        }.get(probability, 1.0)
        
        impact_multiplier = {
            "crítico": 3,
            "alto": 2,
            "medio": 1,
            "bajo": 0.5
        }.get(impact, 1)
        
        return int(base_score * prob_multiplier * impact_multiplier)
