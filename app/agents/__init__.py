"""
AI Agents package
"""
from .threat_agent import ThreatDetectionAgent
from .response_agent import ResponseAgent
from .learning_agent import LearningAgent

__all__ = [
    "ThreatDetectionAgent",
    "ResponseAgent",
    "LearningAgent"
]

# Global agent instances
threat_agent = None
response_agent = None
learning_agent = None


async def initialize_agents():
    """Initialize all AI agents"""
    global threat_agent, response_agent, learning_agent

    threat_agent = ThreatDetectionAgent()
    response_agent = ResponseAgent()
    learning_agent = LearningAgent()

    await threat_agent.initialize()
    await response_agent.initialize()
    await learning_agent.initialize()


async def start_agents():
    """Start all AI agents"""
    if threat_agent:
        await threat_agent.start()
    if response_agent:
        await response_agent.start()
    if learning_agent:
        await learning_agent.start()


async def stop_agents():
    """Stop all AI agents"""
    if threat_agent:
        await threat_agent.stop()
    if response_agent:
        await response_agent.stop()
    if learning_agent:
        await learning_agent.stop()
