"""Turn an existing decision into one actionable review request."""

from __future__ import annotations

from dataclasses import dataclass, field

from .automation import automation_group, decision_status
from .models import TriageRecord, VerdictLabel


@dataclass(slots=True)
class Question:
    """One thing only a human can answer, with the place to answer it from."""

    text: str
    look_at: list[str] = field(default_factory=list)
    if_yes: str = ""
    if_no: str = ""

    def as_dict(self) -> dict:
        return {"question": self.text, "look_at": self.look_at, "if_yes": self.if_yes, "if_no": self.if_no}


@dataclass(slots=True)
class ReviewBrief:
    established: list[str] = field(default_factory=list)
    questions: list[Question] = field(default_factory=list)
    minutes_saved_note: str = ""

    @property
    def actionable(self) -> bool:
        return bool(self.questions)

    def as_dict(self) -> dict:
        return {
            "established": self.established,
            "questions": [q.as_dict() for q in self.questions],
        }


def build(record: TriageRecord) -> ReviewBrief:
    """Prefer the actual blocking question over generic review or upgrade advice."""
    brief = ReviewBrief()
    status = decision_status(record)
    if status in {"automatic", "excluded"}:
        return brief
    at = record.file_path + (f":{record.start_line}" if record.start_line else "")
    if status == "errors":
        # Provider messages can contain submitted content. Keep them out of tasks.
        brief.questions.append(Question(
            "Можно ли повторить незавершённую проверку после устранения ошибки или ограничения бюджета?",
            [at, "журнал прогона"], "Повторить проверку.", "Оставить находку открытой для ручного разбора.",
        ))
        return brief

    verdict, sca = record.verdict, record.sca
    if sca and sca.package:
        brief.established.append(f"Пакет {sca.package} {sca.installed_version}".strip())
        if sca.fixed_in:
            brief.established.append(f"Указана версия с исправлением {sca.fixed_in}.")
    if status == "unassessed":
        brief.established.append("Применимость не оценивалась.")
        brief.questions.append(Question(
            "Можно ли принять рекомендованное обновление?", [at, "план обновлений"],
            "Проверить сборку и повторить оценку после обновления.", "Передать на оценку применимости.",
        ))
        return brief

    if verdict.vulnerable_symbol:
        symbol = verdict.vulnerable_symbol
        brief.established.append(f"В отчёте указан {symbol.name}" + (f" ({symbol.location})" if symbol.location else ""))
    locations = [step.location for step in verdict.dataflow if step.grounded and step.location]
    look_at = list(dict.fromkeys([at, *locations[:1], *locations[-1:]]))

    question = (verdict.blocking_question or "").strip()
    if not question and status == "blocked":
        objections = record.challenge.get("unresolved")
        if isinstance(objections, list):
            question = next((q.strip() for q in objections if isinstance(q, str) and q.strip()), "")
        if not question and record.challenge_note:
            question = f"Как разрешить возражение второго прохода «{record.challenge_note[:300]}»?"
        if not question:
            question = "Какой результат повторной проверки устраняет отмеченное в отчёте противоречие или пробел?"
    if not question and verdict.verdict is VerdictLabel.unknown:
        gap = next((s.strip() for s in verdict.missing_information if s.strip()), "")
        question = (sca.open_question.strip() if sca else "") or (f"Где зафиксирован недостающий факт «{gap}»?" if gap else "")
    if not question and automation_group(record.kind, record.cwe) == "idor":
        question = "Какое утверждённое правило доступа действует для объекта и операции из отчёта?"
        look_at.append("матрица прав и решение владельца данных")
    if not question and verdict.verdict is VerdictLabel.false_positive:
        question = "Достаточно ли приложенного обоснования для согласования предложенного FP?"
    if not question and verdict.verdict is VerdictLabel.confirmed:
        question = "Подтверждает ли ответственный за ревью вывод отчёта для передачи в исправление?"
    if not question:
        question = "Каких данных не хватает для решения по этой находке?"
    brief.questions.append(Question(text=question, look_at=look_at))
    return brief
