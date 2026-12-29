from __future__ import annotations

from pathlib import Path
from typing import Iterator
from xml.etree import ElementTree

from ..models import Event
from ..safety import UnsafeInput, check_file, reject_xml_entities
from .windows_common import build_event

SUFFIXES = (".xml",)


def parse(path: Path, options) -> Iterator[Event]:
    check_file(path, options.max_file_mb)
    reject_xml_entities(path)
    try:
        for _, element in ElementTree.iterparse(str(path), events=("end",)):
            if _local(element.tag) != "Event":
                continue
            yield build_event(_extract(element))
            element.clear()
    except ElementTree.ParseError as error:
        raise UnsafeInput(f"{path} is not valid XML: {error}") from error


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _extract(element) -> dict[str, str]:
    fields: dict[str, str] = {}
    system = _find(element, "System")
    if system is not None:
        event_id = _find(system, "EventID")
        if event_id is not None and event_id.text:
            fields["Id"] = event_id.text.strip()
        created = _find(system, "TimeCreated")
        if created is not None:
            fields["TimeCreated"] = created.get("SystemTime", "")
        computer = _find(system, "Computer")
        if computer is not None and computer.text:
            fields["Computer"] = computer.text.strip()

    event_data = _find(element, "EventData")
    if event_data is not None:
        for data in event_data:
            if _local(data.tag) != "Data":
                continue
            name = data.get("Name")
            if name and data.text is not None:
                fields[name] = data.text.strip()
    return fields


def _find(element, name: str):
    for child in element:
        if _local(child.tag) == name:
            return child
    return None
