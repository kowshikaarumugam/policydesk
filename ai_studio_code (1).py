from dataclasses import dataclass
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class Completion:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""


@runtime_checkable
class ChatModel(Protocol):
    name: str

    def complete(self, system: str, user: str) -> Completion: ...


@runtime_checkable
class Embedder(Protocol):
    name: str
    min_similarity: float

    def embed(self, texts: list[str], kind: str) -> list[list[float]]: ...