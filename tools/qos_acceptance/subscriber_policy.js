// Single-record, compare-and-swap subscriber policy mutation for acceptance runs.
// All identities and values arrive from the calling environment; nothing is
// hardcoded. Every matched session's AMBR (and the primary session's pcc_rule)
// is backed up before the CAS write; restore refuses if the record or the
// trial values drifted.
const fs = require("fs");

const phase = process.env.QOS_POLICY_PHASE;
const identity = process.env.QOS_POLICY_ID || "";
const backupPath = process.env.QOS_POLICY_BACKUP || "";
let primaryName = process.env.QOS_POLICY_SESSION || "";
const ueBps = Number(process.env.QOS_POLICY_UE_BPS || "0");
const sessionBps = Number(process.env.QOS_POLICY_SESSION_BPS || "0");
const expectUe = process.env.QOS_POLICY_EXPECT_UE_BPS ? Number(process.env.QOS_POLICY_EXPECT_UE_BPS) : null;
const expectSession = process.env.QOS_POLICY_EXPECT_SESSION_BPS ? Number(process.env.QOS_POLICY_EXPECT_SESSION_BPS) : null;
let sessions;
try {
    sessions = JSON.parse(process.env.QOS_POLICY_SESSIONS_JSON || "[]");
} catch (e) {
    throw Error("QOS_POLICY_SESSIONS_JSON is not valid JSON");
}
let rules;
try {
    rules = JSON.parse(process.env.QOS_POLICY_RULES_JSON || "[]");
} catch (e) {
    throw Error("QOS_POLICY_RULES_JSON is not valid JSON");
}

if (!["apply", "restore"].includes(phase)) throw Error("invalid phase");
if (!/^\d{15}$/.test(identity)) throw Error("invalid subscriber identity");
if (!backupPath) throw Error("missing backup path");
if (!Array.isArray(sessions) || !Array.isArray(rules)) throw Error("invalid session/rule list");
if (sessions.length === 0) {
    if (!primaryName) throw Error("missing session name");
    sessions = [{name: primaryName, bps: sessionBps}];
}
if (!primaryName) primaryName = sessions[0].name;
if (!sessions.some(s => s.name === primaryName)) throw Error("primary session not in session list");
for (const s of sessions)
    if (typeof s.name !== "string" || !s.name || !(Number(s.bps) > 0)) throw Error("invalid session target");
const primaryBps = Number(sessions.find(s => s.name === primaryName).bps);
if (phase === "apply" && (!(ueBps > 0) || !(primaryBps > 0))) throw Error("invalid rate values");

const dbh = new Mongo("mongodb://127.0.0.1:27017/?serverSelectionTimeoutMS=3000").getDB("xcloud");
const records = dbh.getCollection("subscribers");
const hits = records.find({imsi: identity}, {_id: 1, imsi: 1, ambr: 1, slice: 1}).limit(2).toArray();
if (hits.length !== 1) throw Error("designated record missing or ambiguous");
const current = hits[0];

function rateBps(entry) {
    if (!entry) return null;
    const value = Number(entry.value), unit = Number(entry.unit);
    if (!isFinite(value) || !isFinite(unit)) return null;
    return value * Math.pow(1000, unit);
}
function sameBps(a, b) { return a !== null && b !== null && Math.abs(a - b) < 0.5; }
function sameAmbr(ambr, target) {
    return !!(ambr && ambr.uplink && ambr.downlink &&
              sameBps(rateBps(ambr.uplink), target) && sameBps(rateBps(ambr.downlink), target));
}
function sameAmbrDoc(a, b) {
    return !!(a && b && sameBps(rateBps(a.uplink), rateBps(b.uplink)) &&
              sameBps(rateBps(a.downlink), rateBps(b.downlink)));
}
function rateDoc(value) {
    return {uplink: {value: NumberInt(value), unit: NumberInt(0)},
            downlink: {value: NumberInt(value), unit: NumberInt(0)}};
}
function normalize(value) {
    if (Array.isArray(value)) return value.map(normalize);
    if (value && typeof value === "object") {
        const out = {};
        for (const key of Object.keys(value)) out[key] = normalize(value[key]);
        return out;
    }
    if (typeof value === "number" && Number.isInteger(value)) return NumberInt(value);
    return value;
}
function ruleSignature(list) {
    return (list || []).map(r => `${Number(r.qos && r.qos.index)}:${(r.flow || []).length}`).sort().join(",");
}

const targets = [];
for (const wanted of sessions) {
    const found = [];
    current.slice.forEach((slice, si) => {
        if (Number(slice.sst) !== 1) return;
        slice.session.forEach((session, pi) => {
            if (session.name === wanted.name) found.push({si, pi, session});
        });
    });
    if (found.length !== 1) throw Error(`designated session ${wanted.name} missing or ambiguous`);
    const {si, pi, session} = found[0];
    targets.push({name: wanted.name, bps: Number(wanted.bps), si, pi,
                  path: `slice.${si}.session.${pi}`, ambr: session.ambr || null,
                  pccRule: session.pcc_rule || []});
}
const trialRules = normalize(rules);
const original = {
    recordId: current._id,
    identity: current.imsi,
    ueAmbr: current.ambr || null,
    targets: targets.map(t => ({name: t.name, ambr: t.ambr, pccRule: t.pccRule})),
};
const trial = {ueBps: ueBps, sessions: targets.map(t => ({name: t.name, bps: t.bps})), rules: trialRules};

if (phase === "apply") {
    if (expectUe !== null && !sameAmbr(current.ambr, expectUe))
        throw Error("UE-AMBR baseline drifted before apply");
    for (const t of targets) {
        if (t.name === primaryName && expectSession !== null && !sameAmbr(t.ambr, expectSession))
            throw Error("session AMBR baseline drifted before apply");
        if (ruleSignature(t.pccRule) !== "")
            throw Error(`pcc_rule baseline for ${t.name} is not empty`);
    }
    fs.writeFileSync(backupPath, EJSON.stringify(original, {relaxed: false}),
                     {flag: "wx", mode: 0o600});
    const conditions = {_id: current._id, imsi: identity, ambr: current.ambr};
    const update = {$set: {ambr: rateDoc(ueBps)}};
    for (const t of targets) {
        conditions[`${t.path}.ambr`] = t.ambr;
        conditions[`${t.path}.pcc_rule`] = t.pccRule;
        update.$set[`${t.path}.ambr`] = rateDoc(t.bps);
        update.$set[`${t.path}.pcc_rule`] = t.name === primaryName ? trialRules : [];
    }
    const result = records.updateOne(conditions, update);
    if (result.matchedCount !== 1 || result.modifiedCount !== 1)
        throw Error("single-record CAS rejected");
    const check = records.findOne({_id: current._id}, {ambr: 1, slice: 1});
    if (!sameAmbr(check.ambr, ueBps)) throw Error("readback UE-AMBR mismatch");
    for (const t of targets) {
        const got = check.slice[t.si].session[t.pi];
        if (!sameAmbr(got.ambr, t.bps)) throw Error(`readback AMBR mismatch for ${t.name}`);
        const expected = t.name === primaryName ? trialRules : [];
        if (ruleSignature(got.pcc_rule) !== ruleSignature(expected))
            throw Error(`readback rule mismatch for ${t.name}`);
    }
    print(JSON.stringify({verified: true, phase, ue_bps: ueBps,
                          sessions: trial.sessions, rules: trialRules.length}));
} else {
    if (!fs.existsSync(backupPath)) throw Error("backup missing");
    const old = EJSON.parse(fs.readFileSync(backupPath, "utf8"), {relaxed: false});
    if (String(old.recordId) !== String(current._id) || old.identity !== identity)
        throw Error("backup ownership changed");
    if (old.targets.length !== targets.length) throw Error("backup target set changed");
    let already = sameAmbrDoc(current.ambr, old.ueAmbr);
    let isTrial = sameAmbr(current.ambr, trial.ueBps);
    const conditions = {_id: current._id, imsi: identity, ambr: current.ambr};
    const update = {$set: {ambr: old.ueAmbr}};
    for (const t of targets) {
        const saved = old.targets.find(x => x.name === t.name);
        if (!saved) throw Error(`backup lost session ${t.name}`);
        const now = current.slice[t.si].session[t.pi];
        already = already && sameAmbrDoc(now.ambr, saved.ambr) &&
                  ruleSignature(now.pcc_rule) === ruleSignature(saved.pccRule);
        const trialRule = t.name === primaryName ? trialRules : [];
        isTrial = isTrial && sameAmbr(now.ambr, t.bps) &&
                  ruleSignature(now.pcc_rule) === ruleSignature(trialRule);
        conditions[`${t.path}.ambr`] = now.ambr;
        conditions[`${t.path}.pcc_rule`] = now.pcc_rule;
        update.$set[`${t.path}.ambr`] = saved.ambr;
        update.$set[`${t.path}.pcc_rule`] = saved.pccRule;
    }
    if (already) {
        print(JSON.stringify({verified: true, phase, restored: true, alreadyRestored: true}));
        quit(0);
    }
    if (!isTrial) throw Error("unexpected policy change blocks automated restore");
    const result = records.updateOne(conditions, update);
    if (result.matchedCount !== 1 || result.modifiedCount !== 1)
        throw Error("restore CAS rejected");
    const check = records.findOne({_id: current._id}, {ambr: 1, slice: 1});
    if (!sameAmbrDoc(check.ambr, old.ueAmbr)) throw Error("readback UE-AMBR restore mismatch");
    for (const t of targets) {
        const saved = old.targets.find(x => x.name === t.name);
        const got = check.slice[t.si].session[t.pi];
        if (!sameAmbrDoc(got.ambr, saved.ambr)) throw Error(`readback AMBR restore mismatch for ${t.name}`);
        if (ruleSignature(got.pcc_rule) !== ruleSignature(saved.pccRule))
            throw Error(`readback rule restore mismatch for ${t.name}`);
    }
    print(JSON.stringify({verified: true, phase, restored: true}));
}
