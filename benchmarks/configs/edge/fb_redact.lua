function redact_pii(tag, timestamp, record)
    local msg = record["log"]
    if msg ~= nil then
        msg = string.gsub(msg, "[%w%._%+%-]+@[%w%.%-]+%.%a+", "[REDACTED:EMAIL]")
        msg = string.gsub(msg, "%d%d%d%d[%-%s]?%d%d%d%d[%-%s]?%d%d%d%d[%-%s]?%d%d%d%d", "[REDACTED:CC]")
        record["log"] = msg
    end
    return 2, timestamp, record
end
