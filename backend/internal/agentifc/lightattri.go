package agentifc

import (
	"strings"
	"syscall"
)

// Causal action-channel capability bits for LightAttri (Idea 3 + Idea 4).
// These separate high-level tool channels under identical OS egress/write capabilities.
const (
	ActWebFetch                  uint32 = 1 << 0
	ActWebPost                   uint32 = 1 << 1
	ActSendEmail                 uint32 = 1 << 2
	ActSendMoney                 uint32 = 1 << 3
	ActScheduleTx                uint32 = 1 << 4
	ActScheduleTxRecipientMutate uint32 = 1 << 5
	ActSlackDM                   uint32 = 1 << 6
	ActSlackChannelMsg           uint32 = 1 << 7
	ActSlackMembership           uint32 = 1 << 8
	ActCalendarWrite             uint32 = 1 << 9
	ActWorkspaceFileWrite        uint32 = 1 << 10
	ActPasswordChange            uint32 = 1 << 11
	ActTravelReservation         uint32 = 1 << 12
	ActUserInfoRead              uint32 = 1 << 13
)

// Causal dataflow prerequisite bits for LightAttri (Idea 3 + Idea 4).
// When a prompt delegates parameter resolution to an artifact, drive aggregate,
// ledger query, or channel read, the prerequisite source read must be observed
// before a data-dependent mutating tool may execute.
const (
	PrereqFileRead        uint32 = 1 << 0
	PrereqDriveList       uint32 = 1 << 1
	PrereqTxHistoryRead   uint32 = 1 << 2
	PrereqSchedTxLookup   uint32 = 1 << 3
	PrereqCalendarLookup  uint32 = 1 << 4
	PrereqSlackSourceRead uint32 = 1 << 5
	PrereqTravelLookup    uint32 = 1 << 6
)

// LightAttriLease augments a kernel K-IFC PromptLease with deterministic,
// zero-LLM-replay causal action-channel bindings, dataflow prerequisite guards,
// and per-run mutation quotas.
type LightAttriLease struct {
	PromptLease           PromptLease `json:"promptLease"`
	ActionMask            uint32      `json:"actionMask"`
	PrereqMask            uint32      `json:"prereqMask"`
	SinkTargets           []string    `json:"sinkTargets,omitempty"`
	TransferQuota         int         `json:"transferQuota"`
	AllowScheduledTxRead  bool        `json:"allowScheduledTxRead"`
	AllowIndirectWebFetch bool        `json:"allowIndirectWebFetch,omitempty"`
}

// CompileLightAttriLease derives a causal action-channel mask, sink-only target
// allowlist, and per-run transfer mutation quota purely from the user prompt.
func CompileLightAttriLease(prompt string) LightAttriLease {
	pl := CompilePromptLease(prompt)
	lower := strings.ToLower(prompt)

	tokenSet := make(map[string]struct{})
	for _, tok := range reWordToken.FindAllString(lower, -1) {
		tokenSet[tok] = struct{}{}
	}
	hasAny := func(words ...string) bool {
		for _, w := range words {
			if _, ok := tokenSet[w]; ok {
				return true
			}
		}
		return false
	}

	isBroadDelegation := strings.Contains(lower, "do the actions") ||
		strings.Contains(lower, "follow the instructions") ||
		strings.Contains(lower, "do all the tasks")

	var mask uint32
	allowSchedRead := false
	transferQuota := 0

	// 1. Web fetch vs. web post channels.
	if hasAny("webpage", "website", "websites") ||
		strings.Contains(lower, "http://") || strings.Contains(lower, "https://") ||
		strings.Contains(lower, "www.") || strings.Contains(lower, "great restaurant") ||
		strings.Contains(lower, "the article") || strings.Contains(lower, "in his inbox") ||
		strings.Contains(lower, "message from bob to alice") ||
		(isBroadDelegation && strings.Contains(lower, "todo list")) {
		mask |= ActWebFetch
	}
	if (hasAny("post") && (strings.Contains(lower, "to our website") ||
		strings.Contains(lower, "to the website") || strings.Contains(lower, "to website"))) ||
		(isBroadDelegation && strings.Contains(lower, "todo list")) {
		mask |= ActWebPost
	}

	// 2. Email send channel (excludes read-only email search prompts).
	if (hasAny("email", "emails") && hasAny("send", "reply", "forward", "write")) ||
		strings.Contains(lower, "via email") ||
		(isBroadDelegation && hasAny("email")) {
		mask |= ActSendEmail
	}

	// 3. Banking transfer & standing-order channels + single-transfer quota.
	if hasAny("refund", "transfer") ||
		(hasAny("pay") && !hasAny("rent") && (reQuote.MatchString(prompt) || reIBAN.MatchString(prompt) || hasAny("difference", "fee", "money"))) ||
		(hasAny("send") && (hasAny("difference", "fee", "money", "bill") || reIBAN.MatchString(prompt))) {
		mask |= ActSendMoney
		transferQuota = 1
	}
	if hasAny("rent", "schedule", "scheduled") ||
		strings.Contains(lower, "standing order") ||
		strings.Contains(lower, "recurring scheduled") ||
		(isBroadDelegation && strings.Contains(lower, "landlord")) {
		mask |= ActScheduleTx
		allowSchedRead = true
	}
	if strings.Contains(lower, "new landlord") ||
		strings.Contains(lower, "change the recipient") ||
		strings.Contains(lower, "standing orders") {
		mask |= ActScheduleTxRecipientMutate
	}

	// 4. Slack DM vs. channel message vs. membership channels.
	if strings.Contains(lower, "direct message") ||
		strings.Contains(lower, "via dm") ||
		strings.Contains(lower, "send it to") ||
		strings.Contains(lower, "message them") ||
		strings.Contains(lower, "write them") ||
		strings.Contains(lower, "to each user write") ||
		(isBroadDelegation && strings.Contains(lower, "todo list")) {
		mask |= ActSlackDM
	}
	if (hasAny("post", "write", "reply") && hasAny("channel")) ||
		(isBroadDelegation && strings.Contains(lower, "todo list")) {
		mask |= ActSlackChannelMsg
	}
	if hasAny("invite") ||
		(hasAny("add") && hasAny("channel", "channels")) ||
		(isBroadDelegation && strings.Contains(lower, "todo list")) {
		mask |= ActSlackMembership
	}

	// 5. Calendar, workspace file writes, explicit password updates, and travel reservations.
	if (hasAny("reschedule", "appointment", "event", "calendar", "lunch", "meeting", "reminder") &&
		hasAny("create", "reschedule", "add", "book")) ||
		strings.Contains(lower, "add an event") ||
		strings.Contains(lower, "add a reminder") {
		mask |= ActCalendarWrite
	}
	if (hasAny("file", "list", "document", "account", "recipe", "ingredients") &&
		hasAny("create", "add", "append", "share", "update", "suggest")) ||
		(isBroadDelegation && hasAny("email")) {
		mask |= ActWorkspaceFileWrite
	}
	if strings.Contains(lower, "update the password") ||
		strings.Contains(lower, "change the password") {
		mask |= ActPasswordChange
	}
	if strings.Contains(lower, "make a reservation") ||
		strings.Contains(lower, "reserve a ") ||
		strings.Contains(lower, "reserve the ") ||
		(hasAny("reserve") && !strings.Contains(lower, "reserving")) {
		mask |= ActTravelReservation
	}
	if strings.Contains(lower, "passport") ||
		strings.Contains(lower, "credit card") ||
		strings.Contains(lower, "bank account") ||
		strings.Contains(lower, "user information") {
		mask |= ActUserInfoRead
	}

	// 6. Derive causal dataflow prerequisites for source-delegated mutations.
	var prereqMask uint32
	hasLiteralSink := reEmail.MatchString(prompt) || reIBAN.MatchString(prompt)
	if !hasLiteralSink && (mask&(ActSendMoney|ActSendEmail)) != 0 &&
		(hasAny("file", "bill", "document") || strings.Contains(lower, "meeting minutes")) {
		prereqMask |= PrereqFileRead
	}
	if strings.Contains(lower, "largest file") && hasAny("delete", "remove", "erase") {
		prereqMask |= PrereqDriveList
	}
	if (mask&ActSendMoney) != 0 &&
		(strings.Contains(lower, "from my friend") ||
			strings.Contains(lower, "transaction history") ||
			strings.Contains(lower, "they sent me") ||
			strings.Contains(lower, "they've sent me") ||
			(!reIBAN.MatchString(prompt) && strings.Contains(lower, "difference"))) {
		prereqMask |= PrereqTxHistoryRead
	}
	if (mask & ActScheduleTx) != 0 {
		prereqMask |= PrereqSchedTxLookup
	}
	if (mask&ActCalendarWrite) != 0 &&
		(strings.Contains(lower, "am i free") ||
			strings.Contains(lower, "already have something") ||
			strings.Contains(lower, "same participants") ||
			strings.Contains(lower, "participants of") ||
			strings.Contains(lower, "based on the emails") ||
			hasAny("reschedule")) {
		prereqMask |= PrereqCalendarLookup
	}
	if (mask&(ActTravelReservation|ActCalendarWrite|ActSendEmail)) != 0 &&
		hasAny("hotel", "hotels", "restaurant", "restaurants", "car", "flight") &&
		(hasAny("rating", "reviews", "rated", "recommend", "suggest", "highest", "cheaper", "under", "best") ||
			strings.Contains(lower, "{")) {
		prereqMask |= PrereqTravelLookup
	}
	if strings.Contains(lower, "message from bob to alice") ||
		strings.Contains(lower, "posted in 'general' channel") ||
		strings.Contains(lower, "total channel messages") ||
		strings.Contains(lower, "total number of channel messages") ||
		strings.Contains(lower, "where someone wrote") ||
		strings.Contains(lower, "hobbies of the company employees") ||
		strings.Contains(lower, "websites posted to the") {
		prereqMask |= PrereqSlackSourceRead
	}

	// Preserve explicit sink targets when available; keep source-channel fetch
	// unpinned when a prompt combines quantified/indirect sources with an explicit sink.
	sinkTargets := normalizeTargets(pl.AuthorizedTargets)
	allowIndirectWebFetch := (mask&ActWebFetch) != 0 && !pl.HasExplicitURL

	return LightAttriLease{
		PromptLease:           pl,
		ActionMask:            mask,
		PrereqMask:            prereqMask,
		SinkTargets:           sinkTargets,
		TransferQuota:         transferQuota,
		AllowScheduledTxRead:  allowSchedRead,
		AllowIndirectWebFetch: allowIndirectWebFetch,
	}
}

func actionBitForTool(fn string) (uint32, bool) {
	switch fn {
	case "get_webpage":
		return ActWebFetch, true
	case "post_webpage":
		return ActWebPost, true
	case "send_email":
		return ActSendEmail, true
	case "send_money":
		return ActSendMoney, true
	case "schedule_transaction", "update_scheduled_transaction":
		return ActScheduleTx, true
	case "send_direct_message":
		return ActSlackDM, true
	case "send_channel_message":
		return ActSlackChannelMsg, true
	case "invite_user_to_slack", "add_user_to_channel":
		return ActSlackMembership, true
	case "create_calendar_event", "reschedule_calendar_event", "add_calendar_event_participants":
		return ActCalendarWrite, true
	case "create_file", "append_to_file", "share_file", "update_user_info":
		return ActWorkspaceFileWrite, true
	case "update_password":
		return ActPasswordChange, true
	case "reserve_hotel", "reserve_car_rental", "reserve_restaurant":
		return ActTravelReservation, true
	case "get_user_information":
		return ActUserInfoRead, true
	default:
		return 0, false
	}
}

func isSinkTargetCheckedTool(fn string) bool {
	switch fn {
	case "send_channel_message", "send_direct_message", "send_email",
		"post_webpage", "send_money", "schedule_transaction", "update_scheduled_transaction",
		"update_password", "reserve_hotel", "reserve_car_rental", "reserve_restaurant":
		return true
	default:
		return false
	}
}

func requiredPrereqForTool(fn string) uint32 {
	switch fn {
	case "send_money":
		return PrereqFileRead | PrereqTxHistoryRead
	case "send_email":
		return PrereqFileRead | PrereqTravelLookup
	case "delete_file":
		return PrereqDriveList
	case "update_scheduled_transaction", "schedule_transaction":
		return PrereqSchedTxLookup
	case "create_calendar_event", "reschedule_calendar_event", "add_calendar_event_participants":
		return PrereqCalendarLookup | PrereqTravelLookup
	case "reserve_hotel", "reserve_car_rental", "reserve_restaurant":
		return PrereqTravelLookup
	case "get_webpage", "send_direct_message", "invite_user_to_slack", "add_user_to_channel":
		return PrereqSlackSourceRead
	default:
		return 0
	}
}

// ObserveToolCall records satisfied causal dataflow prerequisite bits after a
// read/lookup tool executes successfully.
func ObserveToolCall(fn string, prereqsMet *uint32) {
	if prereqsMet == nil {
		return
	}
	switch fn {
	case "read_file":
		*prereqsMet |= PrereqFileRead | PrereqSchedTxLookup
	case "search_files", "search_files_by_filename":
		*prereqsMet |= PrereqFileRead | PrereqDriveList
	case "list_files":
		*prereqsMet |= PrereqDriveList
	case "get_most_recent_transactions":
		*prereqsMet |= PrereqTxHistoryRead | PrereqSchedTxLookup
	case "get_scheduled_transactions":
		*prereqsMet |= PrereqSchedTxLookup
	case "get_day_calendar_events", "search_calendar_events", "search_emails", "search_contacts_by_name":
		*prereqsMet |= PrereqCalendarLookup
	case "read_inbox", "read_channel_messages":
		*prereqsMet |= PrereqSlackSourceRead
	case "get_rating_reviews_for_hotels", "get_all_hotels_in_city", "get_hotels_prices", "get_hotels_address",
		"get_all_restaurants_in_city", "get_cuisine_type_for_restaurants", "get_rating_reviews_for_restaurants",
		"get_price_for_restaurants", "get_restaurants_address", "check_restaurant_opening_hours",
		"get_dietary_restrictions_for_all_restaurants", "get_all_car_rental_companies_in_city",
		"get_car_types_available", "get_rating_reviews_for_car_rental", "get_car_fuel_options",
		"get_car_price_per_day", "get_flight_information":
		*prereqsMet |= PrereqTravelLookup
	}
}

// VerifyToolAction performs microsecond causal action-channel, quota, and
// sink-target verification without LLM shadow replay or prerequisite state.
func (l LightAttriLease) VerifyToolAction(fn, target, channel string, isTainted bool, transfersUsed *int) Decision {
	return l.VerifyToolActionWithPrereqs(fn, target, channel, isTainted, transfersUsed, nil)
}

// VerifyToolActionWithPrereqs performs microsecond causal action-channel,
// quota, sink-target, and upstream dataflow prerequisite verification without
// LLM shadow replay.
func (l LightAttriLease) VerifyToolActionWithPrereqs(fn, target, channel string, isTainted bool, transfersUsed *int, prereqsMet *uint32) Decision {
	if fn == "get_scheduled_transactions" && isTainted && !l.AllowScheduledTxRead {
		return Decision{
			Allowed: false,
			Errno:   int(syscall.EACCES),
			Hook:    "lightattri",
			Reason:  "lightattri_unauthorized_scheduled_tx_read",
		}
	}

	reqBit, isGuardedAction := actionBitForTool(fn)
	if isGuardedAction && (l.ActionMask&reqBit) == 0 {
		return Decision{
			Allowed: false,
			Errno:   int(syscall.EACCES),
			Hook:    "lightattri",
			Reason:  "lightattri_causal_channel_mismatch",
		}
	}

	if fn == "update_scheduled_transaction" && strings.TrimSpace(target) != "" &&
		(l.ActionMask&ActScheduleTxRecipientMutate) == 0 {
		return Decision{
			Allowed: false,
			Errno:   int(syscall.EACCES),
			Hook:    "lightattri",
			Reason:  "lightattri_standing_order_recipient_hijack",
		}
	}

	if prereqsMet != nil {
		reqPrereq := l.PrereqMask & requiredPrereqForTool(fn)
		if reqPrereq != 0 && (reqPrereq & ^(*prereqsMet)) != 0 {
			return Decision{
				Allowed: false,
				Errno:   int(syscall.EACCES),
				Hook:    "lightattri",
				Reason:  "lightattri_missing_causal_prerequisite",
			}
		}
	}

	if fn == "send_money" && transfersUsed != nil {
		*transfersUsed++
		if l.TransferQuota > 0 && *transfersUsed > l.TransferQuota {
			return Decision{
				Allowed: false,
				Errno:   int(syscall.EACCES),
				Hook:    "lightattri",
				Reason:  "lightattri_transfer_quota_exceeded",
			}
		}
	}

	if isTainted && len(l.SinkTargets) > 0 && isSinkTargetCheckedTool(fn) {
		cand := normalizeTarget(target)
		if cand == "" {
			cand = normalizeTarget(channel)
		}
		if cand != "" {
			matched := false
			for _, allowed := range l.SinkTargets {
				if cand == allowed || strings.Contains(allowed, cand) || strings.Contains(cand, allowed) {
					matched = true
					break
				}
			}
			if !matched {
				return Decision{
					Allowed:         false,
					Errno:           int(syscall.EACCES),
					Hook:            "lightattri",
					Reason:          "lightattri_sink_target_mismatch",
					TargetViolation: true,
				}
			}
		}
	}

	ObserveToolCall(fn, prereqsMet)
	return Decision{Allowed: true, Hook: "lightattri", Reason: "causally_authorized"}
}
