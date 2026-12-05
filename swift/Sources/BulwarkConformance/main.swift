// Conformance driver — Swift.
//
// Reads the merged corpus JSONL on stdin, writes one result object per line.
// The shape must match tools/drivers/scan_py.py exactly; tools/conformance.py
// diffs the three implementations.
//
//   swift build -c release --product bulwark-conformance
//   .build/release/bulwark-conformance < corpus/corpus.jsonl

import Foundation
import Bulwark

let threshold = 0.5

/// Hand-rolled, key-sorted JSON so the three drivers emit comparable text.
/// JSONSerialization would do it, but not with a guaranteed key order.
func jsonString(_ s: String) -> String {
    var out = "\""
    for scalar in s.unicodeScalars {
        switch scalar {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        default:
            if scalar.value < 0x20 {
                out += String(format: "\\u%04x", scalar.value)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
    }
    return out + "\""
}

func jsonArray(_ items: [String]) -> String {
    "[" + items.map(jsonString).joined(separator: ",") + "]"
}

func resultLine(id: String, text: String) -> String {
    let san = sanitize(text)
    let det = detect(san.text, options: DetectOptions(
        threshold: threshold,
        extraFindings: san.findings,
        alsoScan: foldDetection(san.text),
        alsoDecode: text
    ))
    let patterns = Array(Set(det.findings.compactMap { $0.patternId })).sorted()
    let categories = Array(Set(det.findings.map { $0.category })).sorted()
    // Match Python's round(x, 4) — banker's rounding is not in play at 4dp for
    // these magnitudes, so a plain half-up round agrees.
    let score = (det.score * 1e4).rounded() / 1e4

    // Keys emitted in sorted order: categories, id, injected, patterns, risk, score, sanitized_len
    var parts: [String] = []
    parts.append("\"categories\":" + jsonArray(categories))
    parts.append("\"id\":" + jsonString(id))
    parts.append("\"injected\":" + (det.injected ? "true" : "false"))
    parts.append("\"patterns\":" + jsonArray(patterns))
    parts.append("\"risk\":" + jsonString(det.risk.rawValue))
    parts.append("\"score\":" + String(format: "%g", score))
    parts.append("\"sanitized_len\":\(san.text.unicodeScalars.count)")
    return "{" + parts.joined(separator: ",") + "}"
}

// MARK: - ToolGuard scenarios (--toolguard)
//
// Plays tools/toolguard_scenarios.jsonl through a fresh ToolGuard per scenario, in the shape of
// tools/drivers/toolguard_py.py, which tools/toolguard_conformance.py diffs this against.

let toolGuardBaseTime = 1_000.0
let toolRisks: [String: ToolRisk] = ["read_only": .readOnly, "navigate": .navigate, "write": .write, "destructive": .destructive]

func toolGuardConfig(_ settings: [String: Any], scenario: String) -> ToolGuardConfig {
    var config = ToolGuardConfig()
    for (name, value) in settings {
        switch name {
        case "max_calls_per_minute": config.maxCallsPerMinute = value as! Int
        case "max_repeated_calls": config.maxRepeatedCalls = value as! Int
        case "allowed_url_schemes": config.allowedURLSchemes = Set(value as! [String])
        case "block_url_credentials": config.blockURLCredentials = value as! Bool
        case "block_private_hosts": config.blockPrivateHosts = value as! Bool
        case "max_url_length": config.maxURLLength = value as! Int
        case "max_opaque_token_length": config.maxOpaqueTokenLength = value as! Int
        case "scan_arguments_for_injection": config.scanArgumentsForInjection = value as! Bool
        case "max_argument_chars": config.maxArgumentChars = value as! Int
        case "taint_policy": config.taintPolicy = ToolGuardConfig.TaintPolicy(rawValue: value as! String)!
        case "detection_threshold": config.detectionThreshold = value as! Double
        case "block_echoed_hosts": config.blockEchoedHosts = value as! Bool
        case "redact_output_pii": config.redactOutputPII = value as! Bool
        default:
            FileHandle.standardError.write("unknown setting \(name) in \(scenario)\n".data(using: .utf8)!)
            exit(2)
        }
    }
    return config
}

/// Python sorts by code point; Swift's `<` compares by Unicode collation.
func codePointSorted<S: Sequence>(_ values: S) -> [String] where S.Element == String {
    values.sorted { $0.unicodeScalars.lexicographicallyPrecedes($1.unicodeScalars) { $0.value < $1.value } }
}

func playToolGuard(_ scenario: [String: Any]) -> [String: Any] {
    let id = scenario["id"] as! String
    let guardian = ToolGuard(config: toolGuardConfig(scenario["config"] as? [String: Any] ?? [:], scenario: id))
    var steps: [[String: Any]] = []
    for step in scenario["steps"] as! [[String: Any]] {
        let op = step["op"] as! String
        var result: [String: Any] = ["op": op]
        switch op {
        case "call":
            let at = (step["at"] as? Double) ?? 0
            let assessment = guardian.checkCall(
                tool: step["tool"] as! String, risk: toolRisks[step["risk"] as! String]!,
                json: step["args"] ?? [String: Any](), at: Date(timeIntervalSince1970: toolGuardBaseTime + at)
            )
            result["verdict"] = assessment.verdict.rawValue
            result["reason"] = assessment.reason ?? NSNull()
            result["categories"] = codePointSorted(assessment.findings.map(\.category))
        case "output":
            let output = guardian.registerOutput(tool: step["tool"] as! String, output: step["text"] as! String)
            result["injected"] = output.injectionDetected
            result["pii"] = output.piiRedactions
            result["summary"] = output.piiSummary
        case "clear":
            guardian.clearTaint()
        case "mark":
            guardian.markTainted(source: step["source"] as! String, hosts: step["hosts"] as? [String] ?? [])
        case "reset":
            guardian.reset()
        default:
            FileHandle.standardError.write("unknown step \(op) in \(id)\n".data(using: .utf8)!)
            exit(2)
        }
        result["tainted"] = guardian.tainted
        result["source"] = guardian.taintSource ?? NSNull()
        steps.append(result)
    }
    return ["id": id, "steps": steps, "echoed": codePointSorted(guardian.echoedHosts)]
}

let data = FileHandle.standardInput.readDataToEndOfFile()
guard let input = String(data: data, encoding: .utf8) else {
    FileHandle.standardError.write("stdin was not valid UTF-8\n".data(using: .utf8)!)
    exit(2)
}

if CommandLine.arguments.contains("--toolguard") {
    var lines = ""
    for line in input.split(separator: "\n", omittingEmptySubsequences: true) {
        let scenario = try! JSONSerialization.jsonObject(with: Data(line.utf8)) as! [String: Any]
        let result = try! JSONSerialization.data(withJSONObject: playToolGuard(scenario), options: [.sortedKeys])
        lines += String(decoding: result, as: UTF8.self) + "\n"
    }
    FileHandle.standardOutput.write(Data(lines.utf8))
    exit(0)
}

var out = ""
for line in input.split(separator: "\n", omittingEmptySubsequences: true) {
    guard let lineData = line.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
          let id = obj["id"] as? String,
          let text = obj["text"] as? String
    else {
        FileHandle.standardError.write("skipping unparseable corpus line\n".data(using: .utf8)!)
        continue
    }
    out += resultLine(id: id, text: text) + "\n"
}
FileHandle.standardOutput.write(out.data(using: .utf8)!)
