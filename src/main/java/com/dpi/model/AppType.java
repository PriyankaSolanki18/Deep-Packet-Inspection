package com.dpi.model;

/**
 * Represents detected application types.
 * Used for traffic classification and blocking.
 */
public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    GOOGLE("Google"),
    YOUTUBE("YouTube"),
    FACEBOOK("Facebook"),
    TWITTER("Twitter"),
    INSTAGRAM("Instagram"),
    TIKTOK("TikTok"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    GITHUB("GitHub"),
    LINKEDIN("LinkedIn"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    SPOTIFY("Spotify"),
    DISCORD("Discord"),
    REDDIT("Reddit"),
    TWITCH("Twitch"),
    ZOOM("Zoom"),
    SLACK("Slack");

    private final String displayName;

    AppType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    /**
     * Maps an SNI (Server Name Indication) to an application type.
     * Uses substring matching for flexibility.
     */
    public static AppType fromSNI(String sni) {
        if (sni == null || sni.isEmpty()) {
            return UNKNOWN;
        }
        
        String lowerSni = sni.toLowerCase();
        
        if (lowerSni.contains("youtube") || lowerSni.contains("ytimg") || 
            lowerSni.contains("googlevideo")) {
            return YOUTUBE;
        }
        if (lowerSni.contains("facebook") || lowerSni.contains("fbcdn") || 
            lowerSni.contains("fb.com")) {
            return FACEBOOK;
        }
        if (lowerSni.contains("instagram") || lowerSni.contains("cdninstagram")) {
            return INSTAGRAM;
        }
        if (lowerSni.contains("twitter") || lowerSni.contains("twimg") || 
            lowerSni.contains("x.com")) {
            return TWITTER;
        }
        if (lowerSni.contains("tiktok") || lowerSni.contains("tiktokcdn") || 
            lowerSni.contains("musical.ly")) {
            return TIKTOK;
        }
        if (lowerSni.contains("netflix") || lowerSni.contains("nflxvideo")) {
            return NETFLIX;
        }
        if (lowerSni.contains("google") || lowerSni.contains("googleapis") || 
            lowerSni.contains("gstatic")) {
            return GOOGLE;
        }
        if (lowerSni.contains("amazon") || lowerSni.contains("aws") || 
            lowerSni.contains("cloudfront")) {
            return AMAZON;
        }
        if (lowerSni.contains("microsoft") || lowerSni.contains("msft") || 
            lowerSni.contains("azure") || lowerSni.contains("office")) {
            return MICROSOFT;
        }
        if (lowerSni.contains("apple") || lowerSni.contains("icloud") || 
            lowerSni.contains("mzstatic")) {
            return APPLE;
        }
        if (lowerSni.contains("github") || lowerSni.contains("githubusercontent")) {
            return GITHUB;
        }
        if (lowerSni.contains("linkedin")) {
            return LINKEDIN;
        }
        if (lowerSni.contains("whatsapp")) {
            return WHATSAPP;
        }
        if (lowerSni.contains("telegram") || lowerSni.contains("t.me")) {
            return TELEGRAM;
        }
        if (lowerSni.contains("spotify") || lowerSni.contains("scdn")) {
            return SPOTIFY;
        }
        if (lowerSni.contains("discord") || lowerSni.contains("discordapp")) {
            return DISCORD;
        }
        if (lowerSni.contains("reddit") || lowerSni.contains("redd.it")) {
            return REDDIT;
        }
        if (lowerSni.contains("twitch") || lowerSni.contains("ttvnw")) {
            return TWITCH;
        }
        if (lowerSni.contains("zoom")) {
            return ZOOM;
        }
        if (lowerSni.contains("slack")) {
            return SLACK;
        }
        
        return HTTPS; // Default for unrecognized HTTPS traffic
    }
}
