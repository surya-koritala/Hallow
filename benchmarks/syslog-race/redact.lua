local find, sub, byte = string.find, string.sub, string.byte
local user = {}
for c in string.gmatch("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-", ".") do user[byte(c)] = true end
-- Looks for the @ first: a pattern that starts with the user name is tried at every letter and is far slower.
function redact(tag, ts, r)
  local m = r["log"]
  if type(m) ~= "string" then return 0, ts, r end
  local at = find(m, "@", 1, true)
  if not at then return 0, ts, r end
  local out, pos = "", 1
  while at do
    local s = at
    while s > pos and user[byte(m, s - 1)] do s = s - 1 end
    local e
    if s < at then e = select(2, find(m, "^[%w%.%-]+%.%a%a+", at + 1)) end
    if e then out = out .. sub(m, pos, s - 1) .. "[REDACTED:EMAIL]"; pos = e + 1; at = find(m, "@", pos, true)
    else at = find(m, "@", at + 1, true) end
  end
  r["log"] = out .. sub(m, pos)
  return 2, ts, r
end
