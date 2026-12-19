// Test the macOS application path. A successful TCP fallback does not count.
import Foundation

final class Probe: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let done = DispatchSemaphore(value: 0)
    var proto = "unknown"
    var code = 0
    var glasgow = false

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        proto = metrics.transactionMetrics.last?.networkProtocolName ?? "unknown"
    }
}

let probe = Probe()
let configuration = URLSessionConfiguration.ephemeral
configuration.httpCookieStorage = nil
configuration.urlCache = nil
configuration.timeoutIntervalForResource = 20
configuration.connectionProxyDictionary = [:]
let session = URLSession(configuration: configuration, delegate: probe, delegateQueue: nil)
var request = URLRequest(url: URL(string: "https://www.cloudflare.com/cdn-cgi/trace")!)
request.assumesHTTP3Capable = true
session.dataTask(with: request) { data, response, _ in
    defer { probe.done.signal() }
    guard let result = response as? HTTPURLResponse, let bytes = data,
          let text = String(data: bytes, encoding: .utf8) else { return }
    probe.code = result.statusCode
    let fields = text.split(separator: "\n")
    probe.glasgow = fields.contains("loc=GB") && fields.contains { $0.hasPrefix("ip=130.209.") }
}.resume()
if probe.done.wait(timeout: .now() + 24) == .timedOut {
    print("HTTP/3 probe timeout")
    exit(2)
}
print("Negotiated", probe.proto, "HTTP", probe.code, "Glasgow range", probe.glasgow)
exit(probe.proto.hasPrefix("h3") && probe.code == 200 && probe.glasgow ? 0 : 1)
