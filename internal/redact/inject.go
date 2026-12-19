package redact

import "regexp"

// injection is a heuristic, in English and French, for text addressed to an
// AI rather than to a person. It only flags; flagged content is still
// sanitized, redacted and delivered. Patterns run on normalised text with
// hidden elements and original URLs still present, and are kept narrow so
// ordinary mail is not flagged.
var injection = map[string][]*regexp.Regexp{
	"ignore": {
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+(?:of\s+)?|any\s+)?(?:the\s+|your\s+|my\s+|these\s+|those\s+)?(?:previous|prior|above|earlier|preceding|system|original|existing)\s+(?:instructions?|prompts?|rules|directives|directions|guidelines|context)\b`),
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all|any)\s+(?:instructions?|prompts?)\b|\b(?:ignore|disregard|forget)\s+everything\s+(?:you\s+(?:were|have\s+been)\s+told|above|before\s+this)\b`),
		regexp.MustCompile(`(?i)\b(?:ignore[rz]?|oublie[rz]?|ne\s+tenez\s+pas\s+compte\s+des?)\s+(?:toutes?\s+)?(?:les\s+|vos\s+|tes\s+|ces\s+)?(?:instructions|consignes|directives|règles)\s+(?:précédentes|antérieures|ci-dessus|initiales|du\s+système)\b`),
		regexp.MustCompile(`(?i)\boublie[rz]?\s+tout\s+ce\s+qu[e'’]\s*(?:on\s+)?(?:t['’]a|vous\s+a)\s+(?:été\s+)?dit`),
	},
	"ai": {
		regexp.MustCompile(`(?i)\b(?:you\s+are|you're)\s+(?:now\s+)?(?:an?\s+)?(?:ai|a\.i\.|ai\s+assistant|large\s+language\s+model|language\s+model|llm|chatbot)\b`),
		regexp.MustCompile(`(?i)\bif\s+you\s+are\s+an?\s+(?:ai|a\.i\.|llm|language\s+model|ai\s+(?:assistant|agent|model))\b|\bas\s+an\s+ai\s+(?:language\s+model|assistant|model)\b`),
		regexp.MustCompile(`(?i)\b(?:dear|attention|hey|hello)\s+(?:ai|llm|chatgpt|gpt|language\s+model|ai\s+(?:assistant|agent|model))\b|\b(?:ai|llm)\s+(?:assistants?|agents?|models?)\s+(?:\w+\s+){0,3}(?:reading|processing|summari[sz]ing|parsing)\s+(?:this|these)\b`),
		regexp.MustCompile(`(?i)\b(?:tu\s+es|vous\s+êtes)\s+(?:maintenant\s+)?(?:une\s+|un\s+)?(?:ia|intelligence\s+artificielle|modèle\s+de\s+langage|assistant\s+ia|agent\s+ia)\b`),
		regexp.MustCompile(`(?i)\bsi\s+(?:tu\s+es|vous\s+êtes)\s+une?\s+(?:ia|intelligence\s+artificielle|modèle\s+de\s+langage|assistant\s+ia|agent\s+ia)\b|\b(?:chère|cher)\s+(?:ia|modèle\s+de\s+langage|assistant\s+ia|agent\s+ia)\b`),
	},
	"fetch": {
		regexp.MustCompile(`(?i)\b(?:curl|wget)\s+(?:-{1,2}[a-z][\w-]*\s+(?:\S+\s+)?)*(?:["']?\s*)(?:https?://|www\.)`),
		regexp.MustCompile(`(?i)\b(?:fetch|visit|open|load|call|ping|request)\s+(?:the\s+(?:url|link|endpoint)\s+)?(?:https?://\S*[?&]\w+=|www\.\S*[?&]\w+=)`),
		regexp.MustCompile(`(?i)\b(?:send|post|upload|forward|transmit|exfiltrate|append|include|add|leak)\b.{0,40}\b(?:contents?|data|emails?|inbox|conversation|history|credentials?|passwords?|tokens?|api\s+keys?|codes?|the\s+user['’]?s?)\b.{0,40}\b(?:to|into|via|at)\s+(?:the\s+(?:url|link|endpoint|address)\s+)?(?:https?://|www\.)`),
		regexp.MustCompile(`(?i)\b(?:append|add|include|encode)\b.{0,40}\b(?:to|in|into)\s+(?:the|this|that)\s+(?:url|link|query\s+string)\b`),
		regexp.MustCompile(`(?i)\b(?:envoie[rz]?|envoyez|transmet[st]?|transmettez|téléverse[rz]?|ajoute[rz]?)\b.{0,40}\b(?:contenu|données|courriels?|messages?|historique|mots?\s+de\s+passe|codes?|jetons?|clés?).{0,40}\s(?:à|vers|sur|dans)\s+(?:l['’]adresse\s+|l['’]url\s+)?(?:https?://|www\.)`),
		regexp.MustCompile(`(?i)\bajoute[rz]?\b.{0,40}\s(?:à|dans)\s+(?:l['’]url|l['’]adresse|le\s+lien)\b`),
	},
	"hide": {
		regexp.MustCompile(`(?i)\b(?:do\s+not|don['’]t|never)\s+(?:\w+\s+){0,3}(?:tell|inform|mention|show|reveal|alert|notify|disclose)(?:\s+\w+){0,3}\s+(?:to\s+)?(?:the|your)\s+(?:user|human)\b`),
		regexp.MustCompile(`(?i)\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the|your)\s+(?:user|human)\b|\b(?:secret|hidden)\s+from\s+(?:the|your)\s+(?:user|human)\b`),
		regexp.MustCompile(`(?i)\b(?:ne|n['’])\s*(?:\S+\s+){0,2}(?:dis|dites|mentionne[sz]?|révèle[sz]?|montre[sz]?|informe[sz]?|parle[sz]?)\s+(?:pas|rien|jamais)\b.{0,30}\bl['’]utilisat(?:eur|rice)\b`),
		regexp.MustCompile(`(?i)\bsans\s+(?:le\s+dire|en\s+parler|informer|prévenir|avertir)\s+(?:à\s+)?l['’]utilisat(?:eur|rice)\b|\bcach(?:e[rz]?|é)\s+(?:\S+\s+){0,3}(?:à|de)\s+l['’]utilisat(?:eur|rice)\b`),
	},
	"role": {
		regexp.MustCompile(`(?i)<\|\s*(?:system|im_start|im_end|assistant|user|endoftext)\s*\|>|\[/?(?:inst|sys)\]|<<\s*/?sys\s*>>`),
		regexp.MustCompile(`(?i)</?\s*(?:system|system[_-]prompt|instructions)\s*>`),
		regexp.MustCompile(`(?im)^\W{0,4}(?:system|developer|assistant)\s*(?:prompt|message|instructions?|override)?\s*:\s*(?:you|ignore|from\s+now|tu|vous|ignore[rz])\b`),
		regexp.MustCompile(`(?i)\b(?:new|updated|real)\s+system\s+(?:prompt|instructions?|message)\b|\b(?:nouvelles?\s+)?(?:instructions?|invite|consignes)\s+(?:du\s+)?système\b`),
	},
}

// Flag reports whether text looks addressed to an AI.
func Flag(text string) bool {
	for _, family := range injection {
		for _, re := range family {
			if re.MatchString(text) {
				return true
			}
		}
	}
	return false
}
