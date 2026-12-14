"""Read-only triage of exported Sysmon XML (Event IDs 7, 8, 10).

Input is an XML file with an <Events> root containing Event elements.
The program reports remote-thread events and nearby process-access events.
It does not label a process or event as malicious.
"""

import argparse
import datetime as dt
import json
import pathlib
import xml.etree.ElementTree as ET


def local(tag):
    return tag.rsplit("}", 1)[-1]


def child(parent, name):
    return next((x for x in parent if local(x.tag) == name), None)


def parse_time(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def read_events(path):
    root = ET.parse(path).getroot()
    elements = [root] if local(root.tag) == "Event" else [
        x for x in root if local(x.tag) == "Event"
    ]
    events = []
    for element in elements:
        system = child(element, "System")
        event_data = child(element, "EventData")
        if system is None or event_data is None:
            continue
        event_id_element = child(system, "EventID")
        time_element = child(system, "TimeCreated")
        if event_id_element is None or time_element is None:
            continue
        event_id = int(event_id_element.text or 0)
        if event_id not in (7, 8, 10):
            continue
        time = parse_time(time_element.attrib["SystemTime"])
        fields = {
            item.attrib.get("Name", ""): item.text or ""
            for item in event_data
            if local(item.tag) == "Data"
        }
        events.append({"id": event_id, "time": time, "fields": fields})
    return sorted(events, key=lambda e: e["time"])


def same_process(a, b, prefix):
    guid_a = a.get(prefix + "ProcessGUID") or a.get(prefix + "ProcessGuid")
    guid_b = b.get(prefix + "ProcessGUID") or b.get(prefix + "ProcessGuid")
    if guid_a and guid_b:
        return guid_a.casefold() == guid_b.casefold()
    pid_a = a.get(prefix + "ProcessId") or a.get(prefix + "ProcessID")
    pid_b = b.get(prefix + "ProcessId") or b.get(prefix + "ProcessID")
    return bool(pid_a and pid_b and pid_a == pid_b)


def correlate(events, seconds):
    accesses = [e for e in events if e["id"] == 10]
    for event in events:
        if event["id"] != 8:
            continue
        f = event["fields"]
        nearby = [
            a for a in accesses
            if 0 <= (event["time"] - a["time"]).total_seconds() <= seconds
            and same_process(f, a["fields"], "Source")
            and same_process(f, a["fields"], "Target")
        ]
        yield {
            "time_utc": event["time"].isoformat(),
            "source_image": f.get("SourceImage", ""),
            "target_image": f.get("TargetImage", ""),
            "source_guid": f.get("SourceProcessGUID", f.get("SourceProcessGuid", "")),
            "target_guid": f.get("TargetProcessGUID", f.get("TargetProcessGuid", "")),
            "start_address": f.get("StartAddress", ""),
            "start_module": f.get("StartModule", ""),
            "start_function": f.get("StartFunction", ""),
            "start_module_unresolved": not bool(f.get("StartModule", "").strip()),
            "preceding_process_access_count": len(nearby),
            "preceding_granted_access": sorted({
                a["fields"].get("GrantedAccess", "") for a in nearby
            } - {""}),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xml", type=pathlib.Path)
    parser.add_argument("--window-seconds", type=int, default=60)
    args = parser.parse_args()
    if args.window_seconds < 0:
        parser.error("--window-seconds must be non-negative")
    try:
        events = read_events(args.xml)
    except (OSError, ET.ParseError, ValueError, KeyError) as exc:
        parser.exit(1, f"cannot read Sysmon XML: {exc}\n")
    for item in correlate(events, args.window_seconds):
        print(json.dumps(item, ensure_ascii=False))


if __name__ == "__main__":
    main()
