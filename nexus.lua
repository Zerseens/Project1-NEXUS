--------------------------------------------------------------------------------
-- NEXUS/1.0  —  Wireshark Dissector
--------------------------------------------------------------------------------
-- ตัวถอดรหัสโปรโตคอล NEXUS/1.0 สำหรับ Wireshark
-- ทำให้ Wireshark อ่านโปรโตคอลที่เราออกแบบเองออก แทนที่จะเห็นเป็น "TCP payload"
-- ก้อนไบต์เปล่า ๆ
--
-- วิธีติดตั้ง (Windows)
--   คัดลอกไฟล์นี้ไปไว้ที่  %APPDATA%\Wireshark\plugins\
--   แล้วเปิด Wireshark  หรือกด Ctrl+Shift+L เพื่อโหลดสคริปต์ใหม่
--
-- วิธีใช้กับ tshark โดยไม่ต้องติดตั้ง
--   tshark -r capture.pcapng -X lua_script:nexus.lua
--
-- ตัวกรอง (display filter) ที่ใช้ได้หลังติดตั้ง
--   nexus                      ดูเฉพาะแพ็กเก็ตของโปรโตคอลนี้
--   nexus.code >= 400          ดูเฉพาะที่ error
--   nexus.method == "PUT"      ดูเฉพาะการอัปโหลด
--   nexus.req_id == 7          ตามรอยคำขอหมายเลข 7 ทั้งชุด
--   nexus.flags.end == 1       หา frame สุดท้ายของแต่ละสตรีม
--------------------------------------------------------------------------------

local nexus = Proto("nexus", "NEXUS/1.0 Application Protocol")

-- ค่าคงที่ ต้องตรงกับ nexus_protocol.py ---------------------------------------
local TCP_PORT = 52001
local UDP_PORT = 52002
local HDR_LEN  = 15          -- ขนาดส่วนหัวไบนารีคงที่

local FRAME_TYPES = {
  [0x01] = "REQUEST",
  [0x02] = "RESPONSE",
  [0x03] = "EVENT",
  [0x04] = "PING",
  [0x05] = "PONG",
}

local STATUS_PHRASES = {
  [100] = "Continue",              [101] = "Challenge Issued",
  [102] = "Processing",            [200] = "OK",
  [201] = "Created",               [202] = "Accepted",
  [204] = "No Content",            [206] = "Partial Content",
  [304] = "Not Modified",          [400] = "Bad Request",
  [401] = "Unauthorized",          [403] = "Forbidden",
  [404] = "Not Found",             [405] = "Method Not Allowed",
  [409] = "Conflict",              [413] = "Payload Too Large",
  [415] = "Unsupported Media Type",[422] = "Checksum Mismatch",
  [426] = "Upgrade Required",      [429] = "Too Many Requests",
  [500] = "Internal Server Error", [501] = "Not Implemented",
  [503] = "Service Unavailable",   [507] = "Insufficient Storage",
}

-- นิยามฟิลด์ที่จะให้ Wireshark กรองได้ ----------------------------------------
local f = {
  magic     = ProtoField.string("nexus.magic",      "Magic"),
  version   = ProtoField.uint8 ("nexus.version",    "Version",      base.DEC),
  ftype     = ProtoField.uint8 ("nexus.type",       "Frame Type",   base.HEX, FRAME_TYPES),
  flags     = ProtoField.uint8 ("nexus.flags",      "Flags",        base.HEX),
  fl_comp   = ProtoField.bool  ("nexus.flags.compressed", "COMPRESSED", 8, nil, 0x01),
  fl_more   = ProtoField.bool  ("nexus.flags.more",       "MORE",       8, nil, 0x02),
  fl_end    = ProtoField.bool  ("nexus.flags.end",        "END",        8, nil, 0x04),
  req_id    = ProtoField.uint32("nexus.req_id",     "Request ID",   base.DEC),
  hlen      = ProtoField.uint16("nexus.hlen",       "Header Length",base.DEC),
  plen      = ProtoField.uint32("nexus.plen",       "Payload Length", base.DEC),

  startline = ProtoField.string("nexus.start_line", "Start-Line"),
  method    = ProtoField.string("nexus.method",     "Method"),
  target    = ProtoField.string("nexus.target",     "Target"),
  code      = ProtoField.uint16("nexus.code",       "Status Code",  base.DEC),
  phrase    = ProtoField.string("nexus.phrase",     "Status Phrase"),
  event     = ProtoField.string("nexus.event",      "Event Name"),

  header    = ProtoField.string("nexus.header",     "Header"),
  hdr_name  = ProtoField.string("nexus.header.name",  "Name"),
  hdr_value = ProtoField.string("nexus.header.value", "Value"),

  payload   = ProtoField.bytes ("nexus.payload",    "Payload"),
  paytext   = ProtoField.string("nexus.payload.text", "Payload (text)"),
}
nexus.fields = f

-- แจ้งเตือนระดับ expert เวลาเจอ status ที่เป็นข้อผิดพลาด ----------------------
local ef_client = ProtoExpert.new("nexus.client_error", "NEXUS client error (4xx)",
                                  expert.group.RESPONSE_CODE, expert.severity.WARN)
local ef_server = ProtoExpert.new("nexus.server_error", "NEXUS server error (5xx)",
                                  expert.group.RESPONSE_CODE, expert.severity.ERROR)
nexus.experts = { ef_client, ef_server }

--------------------------------------------------------------------------------
-- ตัวช่วย
--------------------------------------------------------------------------------

local function flags_text(v)
  local parts = {}
  if bit.band(v, 0x01) ~= 0 then parts[#parts + 1] = "COMPRESSED" end
  if bit.band(v, 0x02) ~= 0 then parts[#parts + 1] = "MORE" end
  if bit.band(v, 0x04) ~= 0 then parts[#parts + 1] = "END" end
  if #parts == 0 then return "none" end
  return table.concat(parts, "|")
end

--------------------------------------------------------------------------------
-- บอก Wireshark ว่า 1 frame ยาวเท่าไร
--
-- นี่คือ "ปัญหา framing" ตัวเดียวกับที่โปรแกรมเราต้องแก้เลย: Wireshark เห็น TCP
-- เป็นสายไบต์ยาว ๆ เหมือนกัน จึงต้องอ่านหัว 15 ไบต์ก่อน เพื่อรู้ HLEN กับ PLEN
-- แล้วจึงคำนวณได้ว่า frame นี้จบตรงไหน  ฟังก์ชัน dissect_tcp_pdus() จะจัดการ
-- ประกอบ frame ที่ถูกแบ่งข้าม TCP segment ให้เองจากความยาวที่เราคืนไป
--------------------------------------------------------------------------------
local function get_frame_len(tvb, pinfo, offset)
  if tvb:len() - offset < HDR_LEN then
    return 0                                     -- ยังไม่พอ ขอ segment ถัดไป
  end
  local hlen = tvb(offset + 9, 2):uint()
  local plen = tvb(offset + 11, 4):uint()
  return HDR_LEN + hlen + plen
end

--------------------------------------------------------------------------------
-- ถอดรหัส 1 frame
--------------------------------------------------------------------------------
local function dissect_frame(tvb, pinfo, tree)
  local magic = tvb(0, 2):string()
  if magic ~= "NX" then
    return 0                                     -- ไม่ใช่ NEXUS ปล่อยผ่าน
  end

  local ver    = tvb(2, 1):uint()
  local ftype  = tvb(3, 1):uint()
  local flags  = tvb(4, 1):uint()
  local req_id = tvb(5, 4):uint()
  local hlen   = tvb(9, 2):uint()
  local plen   = tvb(11, 4):uint()

  local tname = FRAME_TYPES[ftype] or string.format("UNKNOWN(0x%02x)", ftype)

  -- ---------- header block ----------
  local start_line, header_lines = "", {}
  if hlen > 0 then
    local block = tvb(HDR_LEN, hlen):string()
    local first = true
    for line in string.gmatch(block, "([^\r\n]+)") do
      if first then
        start_line = line
        first = false
      else
        header_lines[#header_lines + 1] = line
      end
    end
  end

  -- ---------- คอลัมน์สรุปใน Wireshark ----------
  pinfo.cols.protocol = "NEXUS"
  local info
  if ftype == 0x04 or ftype == 0x05 then
    info = tname
  elseif start_line ~= "" then
    info = string.format("%s  [id=%d %s]", start_line, req_id, flags_text(flags))
  else
    info = string.format("%s [id=%d]", tname, req_id)
  end
  pinfo.cols.info:set(info)

  -- ---------- ต้นไม้ของโปรโตคอล ----------
  local root = tree:add(nexus, tvb(), "NEXUS/1.0  " .. tname
                        .. (start_line ~= "" and ("  —  " .. start_line) or ""))

  local hdr = root:add(nexus, tvb(0, HDR_LEN), "Fixed Header (15 bytes)")
  hdr:add(f.magic,   tvb(0, 2))
  hdr:add(f.version, tvb(2, 1))
  hdr:add(f.ftype,   tvb(3, 1))

  local ft = hdr:add(f.flags, tvb(4, 1))
  ft:append_text("  (" .. flags_text(flags) .. ")")
  ft:add(f.fl_comp, tvb(4, 1))
  ft:add(f.fl_more, tvb(4, 1))
  ft:add(f.fl_end,  tvb(4, 1))

  hdr:add(f.req_id, tvb(5, 4)):append_text("   <- ใช้จับคู่ request กับ response")
  hdr:add(f.hlen,   tvb(9, 2))
  hdr:add(f.plen,   tvb(11, 4))

  -- ---------- start-line + headers ----------
  if hlen > 0 then
    local hb = root:add(nexus, tvb(HDR_LEN, hlen),
                        "Header Block (" .. hlen .. " bytes, UTF-8 text)")
    hb:add(f.startline, tvb(HDR_LEN, #start_line))

    if ftype == 0x01 then                                   -- REQUEST
      local method, target = string.match(start_line, "^(%S+)%s+(%S+)")
      if method then
        hb:add(f.method, tvb(HDR_LEN, #method)):set_generated()
        hb:add(f.target, tvb(HDR_LEN, #start_line), target):set_generated()
      end
    elseif ftype == 0x02 then                               -- RESPONSE
      local code = tonumber(string.match(start_line, "^NEXUS/1%.0%s+(%d+)") or "")
      if code then
        local ci = hb:add(f.code, tvb(HDR_LEN, #start_line), code)
        ci:set_generated()
        ci:append_text("  (" .. (STATUS_PHRASES[code] or "Unknown") .. ")")
        hb:add(f.phrase, tvb(HDR_LEN, #start_line),
               STATUS_PHRASES[code] or "Unknown"):set_generated()
        if code >= 500 then
          root:add_proto_expert_info(ef_server, code .. " " .. (STATUS_PHRASES[code] or ""))
        elseif code >= 400 then
          root:add_proto_expert_info(ef_client, code .. " " .. (STATUS_PHRASES[code] or ""))
        end
      end
    elseif ftype == 0x03 then                               -- EVENT
      local name = string.match(start_line, "^EVENT%s+(%S+)")
      if name then
        hb:add(f.event, tvb(HDR_LEN, #start_line), name):set_generated()
      end
    end

    if #header_lines > 0 then
      local hs = hb:add(nexus, tvb(HDR_LEN, hlen),
                        "Headers (" .. #header_lines .. ")")
      for _, line in ipairs(header_lines) do
        local k, v = string.match(line, "^([^:]+):%s*(.*)$")
        local item = hs:add(f.header, tvb(HDR_LEN, hlen), line)
        item:set_generated()
        if k then
          item:add(f.hdr_name,  tvb(HDR_LEN, hlen), k):set_generated()
          item:add(f.hdr_value, tvb(HDR_LEN, hlen), v):set_generated()
        end
      end
    end
  end

  -- ---------- payload ----------
  if plen > 0 then
    local prange = tvb(HDR_LEN + hlen, plen)
    local pt = root:add(f.payload, prange)
    pt:set_text("Payload (" .. plen .. " bytes)")

    if bit.band(flags, 0x01) ~= 0 then
      pt:append_text("  [zlib compressed]")
      -- Wireshark รุ่นใหม่คลาย zlib ให้ได้ ถ้าทำไม่ได้ก็แค่ข้ามไป
      local ok, plain = pcall(function() return prange:uncompress("decompressed") end)
      if ok and plain then
        pt:add(f.paytext, plain, plain:string()):set_generated()
      end
    else
      -- เดาว่าเป็นข้อความไหม จากสัดส่วนไบต์ที่พิมพ์ได้
      local s = prange:string()
      local printable = 0
      for i = 1, math.min(#s, 64) do
        local b = string.byte(s, i)
        if b >= 32 or b == 10 or b == 13 or b == 9 or b >= 128 then
          printable = printable + 1
        end
      end
      if printable >= math.min(#s, 64) * 0.9 then
        pt:add(f.paytext, prange):set_generated()
      end
    end
  end

  return HDR_LEN + hlen + plen
end

--------------------------------------------------------------------------------
-- จุดเข้าหลัก (TCP)
--------------------------------------------------------------------------------
function nexus.dissector(tvb, pinfo, tree)
  if tvb:len() < HDR_LEN then
    pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
    return
  end
  if tvb(0, 2):string() ~= "NX" then
    return 0
  end
  dissect_tcp_pdus(tvb, tree, HDR_LEN, get_frame_len, dissect_frame)
  return tvb:len()
end

--------------------------------------------------------------------------------
-- ช่องทาง UDP: service discovery
--------------------------------------------------------------------------------
local nexus_disc = Proto("nexus_disc", "NEXUS/1.0 Service Discovery (UDP)")

-- ฟิลด์ชุดนี้เป็นของ nexus_disc เท่านั้น (ProtoField ผูกกับ Proto ได้ตัวเดียว)
local d = {
  kind = ProtoField.string("nexus_disc.kind", "Discovery Kind"),
  body = ProtoField.string("nexus_disc.body", "Discovery Body"),
}
nexus_disc.fields = d

function nexus_disc.dissector(tvb, pinfo, tree)
  local s = tvb():string()
  local kind
  if string.sub(s, 1, 15) == "NEXUS-DISCOVER " or s == "NEXUS-DISCOVER" then
    kind = "DISCOVER (broadcast probe)"
  elseif string.sub(s, 1, 12) == "NEXUS-OFFER " then
    kind = "OFFER (server reply)"
  else
    return 0
  end

  pinfo.cols.protocol = "NEXUS-DISC"
  pinfo.cols.info:set(kind)

  local root = tree:add(nexus_disc, tvb(), "NEXUS/1.0 Service Discovery  —  " .. kind)
  root:add(d.kind, tvb(), kind):set_generated()
  local sp = string.find(s, " ")
  if sp then
    root:add(d.body, tvb(sp, tvb:len() - sp))
  end
  return tvb:len()
end

--------------------------------------------------------------------------------
-- ผูกกับพอร์ต
--------------------------------------------------------------------------------
DissectorTable.get("tcp.port"):add(TCP_PORT, nexus)
DissectorTable.get("udp.port"):add(UDP_PORT, nexus_disc)

-- เผื่อรันบนพอร์ตอื่นตอน demo ก็ยังให้ Wireshark ลองเดาให้
nexus:register_heuristic("tcp", function(tvb, pinfo, tree)
  if tvb:len() < HDR_LEN then return false end
  if tvb(0, 2):string() ~= "NX" then return false end
  if tvb(2, 1):uint() ~= 1 then return false end
  if not FRAME_TYPES[tvb(3, 1):uint()] then return false end
  nexus.dissector(tvb, pinfo, tree)
  return true
end)
