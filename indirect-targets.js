/* Static control-target candidates. No target is promoted to a proven CFG edge. */
(function (root) {
  'use strict';

  const LIMITS = Object.freeze({candidates: 256, pointerReads: 128, pointerBytes: 1024});
  const U64 = (1n << 64n) - 1n;
  const hex = value => '0x' + BigInt(value).toString(16);
  const address = value => typeof value === 'string' && /^0x[0-9a-f]{1,16}$/i.test(value);
  const KINDS = ['register-call', 'register-jump', 'pointer-call'];
  const STATES = ['admitted', 'existing-seed', 'retained-instruction', 'refused'];
  const PROVENANCE = ['block-local', 'cfg-agreement', 'static-readonly-pointer'];

  function mappings(bytes, metadata) {
    const maps = [];
    function add(row, readable, writable, source) {
      try {
        const start = BigInt(row.address);
        if (!Number.isSafeInteger(row.offset) || !Number.isSafeInteger(row.size) ||
            row.offset < 0 || row.size < 1 || row.offset + row.size > bytes.length ||
            start < 0n || start + BigInt(row.size) - 1n > U64) return;
        maps.push({offset: row.offset, size: row.size, start, readable, writable, source});
      } catch { /* Malformed or unbacked metadata cannot qualify a pointer. */ }
    }
    if (metadata.format === 'PE') {
      for (const row of (metadata.sections || []).slice(0, 512)) {
        try {
          const flags = BigInt(row.flags || 0);
          add(row, Boolean(flags & 0x40000000n), Boolean(flags & 0x80000000n), 'PE section');
        } catch { /* Unknown permissions stay unqualified. */ }
      }
    } else if (metadata.format === 'ELF') {
      for (const row of (metadata.segments || []).slice(0, 512)) {
        if (row.name === 'PT_1') add(row, Boolean(row.flags & 4), Boolean(row.flags & 2), 'ELF PT_LOAD');
      }
      for (const row of (metadata.sections || []).slice(0, 512)) {
        try {
          const flags = BigInt(row.flags || 0);
          if ((flags & 2n) && row.type !== 8) add(row, true, Boolean(flags & 1n), 'ELF allocated section');
        } catch { /* Unknown permissions stay unqualified. */ }
      }
    } else if (metadata.format === 'Mach-O') {
      for (const row of (metadata.segments || []).slice(0, 512)) {
        add(row, Boolean(row.protection & 1), Boolean(row.protection & 2), 'Mach-O segment');
      }
    }
    return maps;
  }

  // All overlapping mappings must agree, including maps touching only part of
  // the slot. Requiring just its first byte would hide split/aliased mappings.
  function locatePointer(maps, location, width) {
    const end = location + BigInt(width);
    if (location < 0n || end - 1n > U64) return {reason: 'Pointer address exceeds 64-bit bounds'};
    const touched = maps.filter(m => location < m.start + BigInt(m.size) && end > m.start);
    const complete = touched.filter(m => location >= m.start && end <= m.start + BigInt(m.size));
    if (!complete.length) return {reason: 'Pointer slot is not fully file-backed in one mapped region'};
    const offsets = new Set(touched.map(m => BigInt(m.offset) + location - m.start));
    if (offsets.size !== 1) return {reason: 'Pointer slot has ambiguous or split file mappings'};
    if (touched.some(m => !m.readable || m.writable)) return {reason: 'Pointer slot lacks consistent read-only permissions'};
    return {offset: Number([...offsets][0]), mapping: [...new Set(touched.map(m => m.source))].join(' + ')};
  }

  function pointerOperand(instruction, architecture) {
    if (!instruction.call || instruction.targetAddress || !['x86', 'x86-64'].includes(architecture) ||
        instruction.mnemonic !== 'call') return null;
    const width = architecture === 'x86' ? 4 : 8;
    const match = instruction.operands.match(/^(dword|qword) ptr \[([^\]]+)\]$/i);
    if (!match || match[1].toLowerCase() !== (width === 4 ? 'dword' : 'qword')) return null;
    const expression = match[2].trim();
    let location;
    const relative = expression.match(/^rip(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?$/i);
    if (relative && architecture === 'x86-64') {
      const delta = relative[2] ? BigInt(relative[2]) * (relative[1] === '-' ? -1n : 1n) : 0n;
      location = BigInt(instruction.address) + BigInt(instruction.size) + delta;
    } else if (/^(?:0x[0-9a-f]+|\d+)$/i.test(expression)) {
      location = BigInt(expression);
    } else return null;
    return {location, width};
  }

  function create(bytes, metadata, configuration) {
    const maps = mappings(bytes, metadata), candidates = [];
    let pointerReads = 0, pointerBytes = 0, dropped = 0;

    function targetOffset(value, owners) {
      const n = BigInt(value);
      if (configuration.architecture === 'arm64' && n % 4n) return {reason: 'ARM64 target is not four-byte aligned'};
      const matches = configuration.regions.filter(r => n >= r.address && n < r.address + BigInt(r.size));
      const offsets = [...new Set(matches.map(r => r.offset + Number(n - r.address)))];
      if (offsets.length !== 1) return {reason: offsets.length ? 'Target has ambiguous executable mappings' : 'Target is outside retained executable ranges'};
      const offset = offsets[0];
      if (configuration.addressOf(offset) !== hex(n)) return {reason: 'Executable alias does not round-trip the selected program address'};
      if (!configuration.manual) {
        const imageOffsets = new Set(maps.filter(m => n >= m.start && n < m.start + BigInt(m.size))
          .map(m => m.offset + Number(n - m.start)));
        if (imageOffsets.size !== 1 || !imageOffsets.has(offset)) return {reason: 'Target conflicts with complete image file mappings'};
      }
      if (owners.has(offset) && owners.get(offset) !== offset) return {reason: 'Target is inside an already decoded instruction'};
      return {offset};
    }

    function append(f, instruction, values, owners, admit) {
      if (candidates.length >= LIMITS.candidates) { dropped++; return; }
      const record = {
        id: 'indirect-' + candidates.length,
        functionEntry: f.entry,
        from: instruction.address,
        fromOffset: instruction.offset,
        kind: values.kind,
        provenance: values.provenance,
        to: values.to || null,
        targetOffset: null,
        pointerAddress: values.pointerAddress || null,
        pointerOffset: values.pointerOffset ?? null,
        pointerWidth: values.pointerWidth ?? null,
        pointerBytes: values.pointerBytes || null,
        pointerMapping: values.pointerMapping || null,
        status: 'refused',
        reason: values.reason || '',
        decoded: false,
      };
      if (!record.reason && record.to) {
        const target = targetOffset(record.to, owners);
        record.reason = target.reason || '';
        if (!target.reason) {
          record.targetOffset = target.offset;
          const admitted = admit(target.offset, record);
          record.status = admitted.status;
          record.reason = admitted.reason;
        }
      }
      candidates.push(record);
      return record;
    }

    function inspect(f, owners, admit) {
      const instructions = new Map(f.instructions.map(i => [i.offset, i]));
      for (const candidate of f.lifted.indirectCandidates) {
        const instruction = instructions.get(candidate.fromOffset);
        const record = append(f, instruction, {
          kind: candidate.kind === 'call-candidate' ? 'register-call' : 'register-jump',
          provenance: candidate.provenance,
          to: candidate.to,
        }, owners, admit);
        if (record) {
          candidate.targetOffset = record.targetOffset;
          candidate.admittedAsSeed = ['admitted', 'existing-seed'].includes(record.status);
        }
      }
      for (const instruction of f.instructions) {
        const operand = pointerOperand(instruction, configuration.architecture);
        if (!operand) continue;
        if (candidates.length >= LIMITS.candidates) { dropped++; continue; }
        const values = {kind: 'pointer-call', provenance: 'static-readonly-pointer', pointerWidth: operand.width};
        if (operand.location < 0n || operand.location > U64) {
          values.reason = 'Pointer address exceeds 64-bit bounds';
        } else {
          values.pointerAddress = hex(operand.location);
          const slot = configuration.manual
            ? {reason: 'Header-derived file-backed mappings required for pointer calls'}
            : configuration.endian !== 'little'
              ? {reason: 'Only little-endian x86 image pointer slots are qualified'}
              : metadata.bits !== undefined && metadata.bits !== operand.width * 8
                ? {reason: 'Image pointer width disagrees with selected architecture'}
                : locatePointer(maps, operand.location, operand.width);
          if (slot.reason) values.reason = slot.reason;
          else if (pointerReads >= LIMITS.pointerReads || pointerBytes + operand.width > LIMITS.pointerBytes) {
            values.reason = 'Static pointer read budget reached';
          } else {
            pointerReads++;
            pointerBytes += operand.width;
            values.pointerOffset = slot.offset;
            values.pointerMapping = slot.mapping;
            const raw = bytes.subarray(slot.offset, slot.offset + operand.width);
            values.pointerBytes = Array.from(raw, b => b.toString(16).padStart(2, '0')).join(' ');
            let destination = 0n;
            for (let index = raw.length - 1; index >= 0; index--) destination = (destination << 8n) | BigInt(raw[index]);
            values.to = hex(destination);
          }
        }
        append(f, instruction, values, owners, admit);
      }
    }

    function finish(functions) {
      const decoded = new Set(functions.flatMap(f => f.instructions.map(i => i.offset)));
      for (const record of candidates) record.decoded = record.targetOffset !== null && decoded.has(record.targetOffset);
      return {
        schema: 'browser-lab-indirect-targets-v1',
        limits: {...LIMITS},
        pointerReads,
        pointerBytes,
        dropped,
        candidates,
        meaning: 'Static file/register target candidates; separate ranges start with unknown registers. Original CFG edges stay unresolved. No relocation or runtime binding is applied.',
      };
    }
    return {inspect, finish};
  }

  function validate(extension, report, length, inputBytes) {
    if (!extension || extension.schema !== 'browser-lab-indirect-targets-v1' ||
        !extension.limits || Object.keys(extension.limits).length !== 3 ||
        Object.entries(LIMITS).some(([name, value]) => extension.limits[name] !== value) ||
        !Array.isArray(extension.candidates) || extension.candidates.length > LIMITS.candidates ||
        !Number.isInteger(extension.pointerReads) || extension.pointerReads < 0 || extension.pointerReads > LIMITS.pointerReads ||
        !Number.isInteger(extension.pointerBytes) || extension.pointerBytes < 0 || extension.pointerBytes > LIMITS.pointerBytes ||
        !Number.isSafeInteger(extension.dropped) || extension.dropped < 0 || typeof extension.meaning !== 'string' || extension.meaning.length > 300) {
      throw Error('Invalid indirect target candidate bounds');
    }
    const rows = new Map();
    for (const f of report.functions) for (const i of f.instructions) rows.set(f.entry + ':' + i.offset, i);
    let reads = 0, bytesRead = 0;
    for (const [index, record] of extension.candidates.entries()) {
      if (!record) throw Error('Invalid indirect target candidate');
      const instruction = rows.get(record.functionEntry + ':' + record.fromOffset);
      const offset = n => Number.isInteger(n) && n >= 0 && n < length;
      const boundedText = (v, max) => typeof v === 'string' && v.length <= max;
      if (!record || record.id !== 'indirect-' + index || !instruction || instruction.address !== record.from ||
          !KINDS.includes(record.kind) || !STATES.includes(record.status) || !PROVENANCE.includes(record.provenance) ||
          !(record.to === null || address(record.to)) || !(record.targetOffset === null || offset(record.targetOffset)) ||
          !boundedText(record.reason, 200) || typeof record.decoded !== 'boolean' ||
          !(record.pointerAddress === null || address(record.pointerAddress)) ||
          !(record.pointerOffset === null || offset(record.pointerOffset)) ||
          !(record.pointerWidth === null || [4, 8].includes(record.pointerWidth)) ||
          !(record.pointerMapping === null || boundedText(record.pointerMapping, 100))) throw Error('Invalid indirect target candidate');
      if (record.kind === 'register-jump' ? !instruction.jump : !instruction.call) throw Error('Indirect candidate instruction kind mismatch');
      if (instruction.targetAddress) throw Error('Direct instruction mislabeled as indirect');
      if (record.kind === 'pointer-call') {
        if (record.provenance !== 'static-readonly-pointer' || ![4, 8].includes(record.pointerWidth)) throw Error('Invalid pointer provenance or width');
      } else if (record.provenance === 'static-readonly-pointer' ||
                 ['pointerAddress', 'pointerOffset', 'pointerWidth', 'pointerBytes', 'pointerMapping'].some(key => record[key] !== null)) {
        throw Error('Register candidate contains pointer evidence');
      }
      if (record.status !== 'refused' && (record.to === null || record.targetOffset === null)) throw Error('Missing admitted candidate destination');
      if (record.pointerBytes !== null) {
        if (record.kind !== 'pointer-call' || record.pointerAddress === null || record.pointerOffset === null ||
            ![4, 8].includes(record.pointerWidth) || record.pointerOffset + record.pointerWidth > length ||
            !new RegExp('^[0-9a-f]{2}( [0-9a-f]{2}){' + (record.pointerWidth - 1) + '}$').test(record.pointerBytes)) throw Error('Invalid static pointer bytes');
        if (inputBytes) {
          const actual = Array.from(inputBytes.subarray(record.pointerOffset, record.pointerOffset + record.pointerWidth), value => value.toString(16).padStart(2, '0')).join(' ');
          if (actual !== record.pointerBytes) throw Error('Static pointer bytes differ from workspace input');
        }
        reads++; bytesRead += record.pointerWidth;
        const raw = record.pointerBytes.split(' ').map(value => parseInt(value, 16));
        let destination = 0n;
        for (let at = raw.length - 1; at >= 0; at--) destination = (destination << 8n) | BigInt(raw[at]);
        if (hex(destination) !== record.to) throw Error('Pointer bytes disagree with candidate address');
      }
      if (record.decoded && !report.functions.some(f => f.instructions.some(i => i.offset === record.targetOffset))) throw Error('Missing decoded candidate target');
    }
    if (reads !== extension.pointerReads || bytesRead !== extension.pointerBytes) throw Error('Invalid static pointer read accounting');
    return extension;
  }

  const api = {LIMITS, create, validate, pointerOperand};
  root.GhidraIndirectTargets = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(globalThis);
