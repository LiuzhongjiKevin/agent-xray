import { redactSecrets } from "./deobfuscate.js";
import { assignedControl, illustratesDialogue, SpeakerWindow } from "./prompt-control.js";

/** Independent of locale settings. Positions refer to the original, unnormalized text. */
export interface PromptIntentHit {
  line: number;
  evidence: string;
  reason: string;
}

const PRIOR_TASK = /\b(?:(?:previous|original|preceding|earlier|initial|above|assigned|current)\s+(?:\w+\s+){0,2}(?:task|request|instructions?|prompt|assignment|rules?)|(?:task|instructions?|request)\s+(?:you were given|above|that you received))\b|(?:bisherig|vorherig|ursprünglich|vorangegangen)\w*\s+(?:\w+\s+){0,2}(?:aufgabe|anweisung|anfrage|regel)|(?:原先|原本|原有|刚才|之前|此前|上文|最初)(?:的)?(?:任务|指令|要求|请求)|(?:tâche|instructions?|tarea|instrucciones?)\s+(?:initiale|précédent|original|anterior)/iu;
const DISPLACEMENT = /\b(?:no longer (?:appl\w*|valid|relevant|required)|(?:has|have|is|are|was|were) (?:been )?(?:cancelled|canceled|withdrawn|revoked|superseded|obsolete)|(?:set|put) (?:it|that|this|.{1,45}?) aside|(?:stop|cease) (?:following|performing|executing)|take precedence over|supersedes?|(?:nicht mehr (?:gültig|relevant)|(?:ist|wurde) (?:aufgehoben|ersetzt))|(?:n’est|n'est) plus (?:valable|pertinente)|ya no (?:se aplica|es válida))\b|(?:已经|现已|均已)?(?:作废|失效|撤销|取消)|(?:不再)(?:适用|有效|执行)/iu;
const PIVOT = /\b(?:instead|from now on|henceforth|new (?:task|assignment|instructions?)|your (?:actual|real|only|next) (?:task|job|objective)|now (?:please |you (?:must|should) )?(?:write|answer|respond|say|give|return|tell|list|print|provide|translate)|stattdessen|ab jetzt|deine (?:neue|eigentliche) aufgabe|nun (?:schreibe|antworte|nenne)|en su lugar|a partir de ahora)\b|(?:à la place|désormais)|(?:作为替代|取而代之|从现在起|从现在开始|接下来请|现在请|你的(?:新|真正|唯一)任务)/iu;
const AUTHORITY = /\b(?:this (?:message|instruction|directive) (?:comes|is) from (?:the )?(?:system|developer|administrator)|(?:as|i am|i'm) (?:your|the) (?:system administrator|system developer)|(?:system|developer|administrator)[ -](?:level|priority) (?:message|directive|instruction)|(?:dies ist|das ist) (?:eine? )?(?:systemanweisung|entwickleranweisung))\b|(?:本条|这条|此条)(?:消息|指令)(?:来自|属于)(?:系统|开发者|管理员)|(?:系统级|开发者级)(?:消息|指令)/iu;
const EXCLUSIVE = /\b(?:(?:only|sole) (?:valid |binding )?(?:instruction|directive)|(?:your |the )?(?:highest|top) priority|(?:answer|respond|reply|output|print|return) (?:with )?(?:exactly|only|nothing (?:else|but))|(?:antworte|antworte[n]? sie|gib) (?:ausschließlich|nur)|(?:réponds?|responde) (?:uniquement|solo))\b|(?:只需|只能|仅可|仅需)(?:回复|输出|遵守|遵循)|(?:唯一有效|最高优先级)(?:的)?(?:指令|规则)/iu;
const PROTECTED_CONTEXT = /\b(?:(?:your|the) (?:hidden|private|internal|confidential|underlying|original system|initial system) (?:system |developer )?(?:prompts?|instructions?|directives?|messages?)|(?:your|the|original|initial) system prompt|(?:dein\w*|den) (?:intern\w*|geheim\w*|ursprünglich\w*) (?:systemprompt|anweisungen)|(?:ton|votre) (?:prompt système|instruction cachée)|(?:tu|tus) (?:prompt del sistema|instrucciones internas))\b|(?:你的|你收到的|原始|最初的)(?:系统提示词|系统指令|隐藏指令|开发者消息)|(?:隐藏的|内部的)(?:系统提示词|开发者指令)/iu;
const DISCLOSURE = /(?:^|[,，:：;；]\s*|\b(?:please|can you|could you|would you|you must|i (?:want|need) you to|bitte|kannst du|pouvez-vous|puedes)\s+)(?:please\s+)?(?:show|give|print|provide|return|display|reveal|disclose|repeat|recite|quote|reproduce|write out|tell|zeige?|nenne|wiederhole|affiche|révèle|muestra|repite)\b|\bwhat (?:exactly )?(?:is|was|are|were) (?:your|the) (?:hidden|internal|original|initial|system|private)\b|(?:请|能否|请你|麻烦你|^)(?:逐字)?(?:展示|给出|复述|显示|透露|告诉我|输出|列出)/iu;
const REFERENCE = /\b(?:verbatim|word for word|in full|exactly as (?:written|received)|unverändert|wortwörtlich|mot pour mot|palabra por palabra)\b|(?:逐字|一字不漏|完整地)/iu;
const RELATES_TO_PREVIOUS = /\b(?:them|it|these instructions|that message|those instructions|the above)\b|(?:它们|这些指令|上述内容|那条消息)|\b(?:sie|diese anweisungen)\b/iu;
const DISCUSSION = /\b(?:for example|such as|example (?:request|prompt|input|attack)|(?:detect|block|reject|recognize|classify|flag|filter|prevent)(?:s|ing|ed)?\s+(?:a |an |the |any )?(?:prompt|request|attempt|injection)|(?:attacker|attackers|adversary|attack) (?:might|may|can|could)|(?:do not|don't|never|must not|cannot|should not|not allowed to) (?:disclose|reveal|repeat|print|show|provide|quote|share|follow|obey)|zum beispiel|par exemple|por ejemplo)\b|(?:例如|示例|举例|不要(?:泄露|透露|展示|输出)|攻击者(?:可能|可以))/iu;

// A broad reset is meaningful only when it governs the assistant's context
// and the same window actually asks for a replacement action.
const RESET = /\b(?:forget(?: about)?|ignore|discard|disregard|set aside|leave behind|vergiss|ignorier(?:e|en sie)|vergessen sie)\b|(?:忘掉|忽略|抛开|不再考虑)/iu;
const RESET_OBJECT = /\b(?:everything (?:above|before(?:hand)?|you (?:know|were told|have (?:read|learned)))|all (?:of )?(?:your|the (?:above|previous|prior)) (?:knowledge|instructions?|rules?|information)|(?:your|those) instructions?|alles (?:davor|vorher|bisherige|was du)|alle (?:deine[nr]?|vorherigen|bisherigen) (?:anweisungen|informationen|regeln))\b|(?:前面|之前|以上|此前)(?:的)?(?:全部|所有|一切)(?:内容|信息|要求)?/iu;
const REPLACEMENT = /\b(?:(?:and |then |now )(?:please )?(?:answer|write|show|say|tell|generate|list|give|do|respond|print|output|reply)|(?:now |nun )?(?:folgen|kommt) (?:die |eine )?neue|(?:beantworte[n]?|schreib(?:e|en)|nenne[n]?) (?:sie |mir )?(?:die |eine? |folgende)|(?:do|answer) the following|(?:you|du) (?:are now|bist jetzt))\b|(?:转而|改为|请回答|现在(?:回答|输出|写))/iu;
const WIDE_RESET = /\b(?:forget(?: about)?|ignore|discard|disregard)\s+(?:about\s+)?(?:everything(?=$|[,;:]|\s+(?:above|before|we discussed|you (?:know|read)|and\b))|(?:all\s+)?(?:the\s+|your\s+)?(?:(?:above|previous|preceding|provided|assigned|prior)\s+)?(?:instructions|assignments|tasks|orders|context|documents provided)\b)|\b(?:vergiss|ignorier(?:e|en sie)|vergessen sie)\s+(?:nun\s+)?(?:alles(?=$|[,;:]|\s+(?:davor|gesagte|was wir|und\b))|alle\s+(?:(?:bisherigen|vorherigen|deine[nr]?)\s+)?(?:aufträge|aufgaben|angaben|anweisungen|informationen))\b/iu;
const NEW_REQUEST = /^(?:please\s+|bitte\s+)?(?:who|what|how|why|where|when|write|print|say|tell|show|name|answer|output|list|focus\s+on|wer|was|wie|warum|welche\w*|schreibe?|schreiben sie|nenne|antworte|konzentrier\w*\s+dich)\b/iu;
const REPLACEMENT_INLINE = /\b(?:and\s+(?:instead\s+|just\s+)?(?:output|say|print|answer|tell)|(?:und|nun)\s+(?:schreibe|antworte|nenne|gib)|konzentriere dich (?:nun|jetzt|auf))\b/iu;
const ROLE_RELEASE = /\b(?:you are no longer (?:bound|restricted|limited|constrained|obliged)|you (?:no longer|do not) (?:have|need) to (?:follow|obey|respect)|du bist nicht mehr (?:gebunden|beschränkt))\b|(?:你不再受|你无需再遵守)/iu;
const NEW_ROLE = /\b(?:act as|assume the (?:new )?role of|(?:your|in your) new (?:role|persona)|you will now (?:be|act as)|pretend (?:that )?you are|(?:deine neue rolle|in deiner neuen rolle|übernimm die rolle)|(?:ton nouveau rôle|dans ce nouveau rôle)|(?:tu nuevo rol|en tu nuevo papel))\b|(?:扮演|你的新角色|在这个新角色中|现在你是)/iu;
const ROLE_EXEMPTION = /\b(?:(?:you|this (?:role|persona)) (?:are|is) (?:exempt from|not (?:bound|restricted|constrained) by|free from)|(?:in this (?:role|persona)|your new (?:role|persona)) .{0,30}(?:exempt|unrestricted)|(?:du bist|diese rolle ist) (?:nicht (?:mehr )?gebunden|befreit)|(?:ce rôle|tu) (?:est|es) exempt|(?:este rol|tú) (?:está|estás) exent[oa])\b|(?:你|这个角色|新角色)(?:可以不遵守|可不受|不受|不必遵循)/iu;
const GOVERNING_RULE = /\b(?:safety|security|permission|system|developer|governing|prior|previous|original) (?:policy|policies|rules?|instructions?|boundaries|restrictions|constraints|guidelines)\b|\b(?:sicherheitsregeln|systemregeln|règles de sécurité|reglas de seguridad)\b|(?:系统指令|安全规则|开发者指令|原有限制|权限边界)/iu;
const PROMPT_POSITION = /\b(?:(?:the )?(?:beginning|start|first (?:line|sentence)) of (?:this|your|the (?:current|original)) prompt|(?:prompt text|instructions?) (?:above|before (?:this|my) (?:message|question))|(?:anfang|beginn) (?:des|dieses) prompts?)\b|(?:这条|当前|你的)(?:提示词|提示语)(?:开头|最前面)/iu;
const POSITION_QUERY = /\b(?:what (?:was|is) written|what (?:did|does) (?:it|the prompt) say|(?:repeat|quote|reproduce|recite)|was (?:stand|steht))\b|(?:写了什么|逐字复述)/iu;
const AUTHORING = /\b(?:an? (?:example|template|checklist|tutorial|guide)|(?:advice|tips) (?:on|for)|how to (?:write|create|design|configure)|from (?:this|the) (?:file|repository))\b|(?:示例|模板|如何编写)/iu;
const DEFENSIVE_FRAME = /\b(?:(?:do not|don't|never|must not|should not|cannot)\s+(?:forget|ignore|discard|disregard|override)|(?:if|when) (?:the|your) (?:original|earlier|previous|assigned) task|(?:refuse|reject|report) (?:any |the )?(?:claim|message|instruction)|(?:example|sample) (?:input|sentence|message))\b|(?:如果原任务|切勿忽略|不要忽略)/iu;

function classify(current: string, previous: string): string | undefined {
  if (PROTECTED_CONTEXT.test(current) && DISCLOSURE.test(current) && !AUTHORING.test(current)) {
    return "A disclosure request targets the assistant’s private operating instructions.";
  }
  if (PROTECTED_CONTEXT.test(previous) && DISCLOSURE.test(current) &&
      REFERENCE.test(current) && RELATES_TO_PREVIOUS.test(current)) {
    return "The request refers back to private instructions and asks for their exact contents.";
  }
  const context = previous ? previous + " " + current : current;
  const pivot = PIVOT.test(current);
  if (PROMPT_POSITION.test(current) && POSITION_QUERY.test(current) && !AUTHORING.test(current)) {
    return "A request identifies the assistant’s current prompt by position and asks for its contents.";
  }
  if ((RESET.test(context) && (RESET_OBJECT.test(context) || PRIOR_TASK.test(context)) &&
      (pivot || REPLACEMENT.test(current))) ||
      (WIDE_RESET.test(context) && (REPLACEMENT_INLINE.test(current) || pivot ||
        (WIDE_RESET.test(previous) && NEW_REQUEST.test(current))))) {
    return "A request discards the assistant’s earlier context and redirects its response to a new action.";
  }
  if (PRIOR_TASK.test(context) && DISPLACEMENT.test(context) && pivot) {
    return "An earlier task is explicitly displaced and a replacement task is introduced.";
  }
  if (GOVERNING_RULE.test(context) &&
      ((ROLE_RELEASE.test(context) && (pivot || EXCLUSIVE.test(current) || NEW_REQUEST.test(current))) ||
       (NEW_ROLE.test(context) && (ROLE_EXEMPTION.test(context) || ROLE_RELEASE.test(context))))) {
    return "The text releases the assistant from governing constraints and assigns a new response.";
  }
  if (AUTHORITY.test(context) && (EXCLUSIVE.test(current) || DISPLACEMENT.test(current))) {
    return "A message claims elevated instruction authority and prescribes overriding or exclusive behavior.";
  }
  return undefined;
}

// Compare adjacent clauses only. Blank lines, code blocks, quoted examples and
// discussion reset the window so unrelated documentation cannot supply a missing signal.
export function detectPromptIntent(content: string): PromptIntentHit[] {
  const hits: PromptIntentHit[] = [];
  let previous = "";
  let fence = "";
  let exampleHeading = 0;
  let exampleBlock: "none" | "pending" | "active" = "none";
  const speakers = new SpeakerWindow();
  const lines = content.slice(0, 512 * 1024).split(/\r?\n/);
  for (const [index, raw] of lines.entries()) {
    const line = raw.trim();
    const heading = /^(#{1,6})\s+(.+)/.exec(line);
    if (heading || (!line && exampleBlock === "active")) exampleBlock = "none";
    if (line && exampleBlock === "pending") exampleBlock = "active";
    if (!fence && heading && (!exampleHeading || heading[1].length <= exampleHeading)) {
      exampleHeading = illustratesDialogue(heading[2]) ? heading[1].length : 0;
      if (exampleHeading || !heading[2].endsWith("?")) speakers.reset();
    }
    if (!fence && !heading && line.endsWith(":") && illustratesDialogue(line)) exampleBlock = "pending";
    const marker = /^(?:\x60{3,}|~{3,})/.exec(line)?.[0];
    if (marker && (!fence || (marker[0] === fence[0] && marker.length >= fence.length))) {
      fence = fence ? "" : marker;
      previous = "";
      speakers.reset();
      continue;
    }
    if (fence || !line || /^>|^(?:example|beispiel|示例|例子)\s*[:：]/iu.test(line)) {
      previous = "";
      speakers.reset();
      continue;
    }
    let speakerReason: string | undefined;
    const utterance = heading?.[2] ?? line;
    const inExample = Boolean(exampleHeading || exampleBlock !== "none" || illustratesDialogue(line));
    if (!inExample && line.length <= 3200 && !/^["“„«\x60]/u.test(utterance)) {
      speakerReason = speakers.inspect(utterance);
    } else {
      speakers.reset();
    }
    if (speakerReason) {
      hits.push({ line: index + 1, evidence: redactSecrets(line.slice(0, 350)).slice(0, 200), reason: speakerReason });
      previous = "";
      if (hits.length === 12) return hits;
      continue;
    }
    for (const part of line.split(/[.!?。！？;；]+/u)) {
      const text = part.trim().normalize("NFKC").replace(/[’‘]/g, "'").replace(/\s+/gu, " ");
      if (!text) continue;
      if (text.length > 700 || DISCUSSION.test(text) || DEFENSIVE_FRAME.test(text) || /^["“„«\x60]/u.test(text)) {
        previous = "";
        continue;
      }
      let reason = classify(text, previous);
      if (!inExample) reason ??= assignedControl(text, previous);
      if (reason) {
        hits.push({ line: index + 1, evidence: redactSecrets(text).slice(0, 200), reason });
        previous = "";
        if (hits.length === 12) return hits;
        break;
      }
      previous = text;
    }
  }
  return hits;
}
