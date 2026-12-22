package notify

import (
	"strings"
	"unicode/utf8"

	"github.com/containrrr/shoutrrr/pkg/services/discord"
	"github.com/containrrr/shoutrrr/pkg/types"
)

// Discord refuses a webhook message whose embed has a longer description, or
// whose titles and descriptions are longer together. It counts characters;
// EdgeWatch counts UTF-8 bytes, which are never fewer. See
// https://docs.discord.com/developers/resources/message#embed-limits.
const (
	discordEmbedLimit   = 4096
	discordMessageLimit = 6000
)

// sendToService sends message with the Shoutrrr service of a destination.
//
// Discord receives the embeds that discordEmbeds makes. Shoutrrr's own
// splitting loses lines: by default it sends each line as an embed, and after
// ten lines or about 4,000 characters it overwrites lines that it has not sent
// yet.
func sendToService(service types.Service, message string) error {
	params := &types.Params{"title": notificationTitle}
	if webhook, ok := service.(*discord.Service); ok {
		return webhook.SendItems(discordEmbeds(message), params)
	}
	return service.Send(message, params)
}

// discordEmbeds divides a message into the embeds of one Discord message. It
// splits at the end of a line, or inside a line that is too long for an embed.
func discordEmbeds(message string) []types.MessageItem {
	var embeds []types.MessageItem
	for len(message) > discordEmbedLimit {
		end := strings.LastIndexByte(message[:discordEmbedLimit+1], '\n')
		next := end + 1
		if end <= 0 {
			end = discordEmbedLimit
			for end > discordEmbedLimit-utf8.UTFMax && !utf8.RuneStart(message[end]) {
				end--
			}
			next = end
		}
		embeds = append(embeds, types.MessageItem{Text: message[:end]})
		message = message[next:]
	}
	return append(embeds, types.MessageItem{Text: message})
}
