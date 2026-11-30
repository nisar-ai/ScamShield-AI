
"""Tests for the guided cybersecurity assistant."""

import unittest

from scamshield.assistant import (
    AssistantError,
    get_assistant_response,
    get_contextual_response,
)

class AssistantTests(unittest.TestCase):

    def test_empty_question_is_rejected(self):
        with self.assertRaises(AssistantError):
            get_assistant_response("")

    def test_otp_question_returns_otp_guidance(self):
        result = get_assistant_response(
            "Someone is asking for my bank OTP"
        )

        self.assertEqual(result["category"], "OTP and Password Safety")
        self.assertIn("OTP", result["title"])

    def test_roman_urdu_question_returns_otp_guidance(self):
        result = get_assistant_response(
            "Koi mujh se OTP maang raha hai"
        )

        self.assertEqual(result["category"], "OTP and Password Safety")

    def test_clicked_link_question_returns_link_guidance(self):
        result = get_assistant_response(
            "I clicked a suspicious link"
        )

        self.assertEqual(result["category"], "Suspicious Link Safety")

    def test_phishing_question_returns_phishing_guidance(self):
        result = get_assistant_response(
            "How can I identify a phishing email?"
        )

        self.assertEqual(result["category"], "Phishing Awareness")

    def test_hacked_account_question_returns_security_guidance(self):
        result = get_assistant_response(
            "I think my account was hacked"
        )

        self.assertEqual(result["category"], "Account Security")

    def test_unknown_question_returns_general_guidance(self):
        result = get_assistant_response(
            "How can I stay safe online?"
        )

        self.assertEqual(result["category"], "General Cybersecurity")

    def test_very_long_question_is_rejected(self):
        with self.assertRaises(AssistantError):
            get_assistant_response("A" * 1001)
            
            
            
            
    def test_otp_incident_is_remembered_in_follow_up(self):
        first_response = get_assistant_response(
            "I shared my Easypaisa OTP with someone."
        )

        follow_up = get_contextual_response(
            "They also know my phone number. Can they steal my money?",
            first_response,
        )

        self.assertEqual(
            follow_up["category"],
            "OTP and Password Safety",
        )
        self.assertIn("phone number", follow_up["title"].lower())
        self.assertEqual(
            follow_up["incident_context"]["incident"],
            "otp_shared",
        )

    def test_first_action_follow_up_mentions_easypaisa(self):
        first_response = get_assistant_response(
            "I shared my Easypaisa OTP with someone."
        )

        follow_up = get_contextual_response(
            "What should I do first?",
            first_response,
        )

        self.assertIn(
            "Easypaisa",
            follow_up["steps"][0],
        )
        self.assertEqual(
            follow_up["incident_context"]["incident"],
            "otp_shared",
        )

    def test_new_phishing_topic_replaces_otp_context(self):
        first_response = get_assistant_response(
            "I shared my Easypaisa OTP with someone."
        )

        new_response = get_contextual_response(
            "I received a message saying I won a free iPhone "
            "if I pay a delivery fee. Is it real?",
            first_response,
        )

        self.assertEqual(
            new_response["category"],
            "Phishing Awareness",
        )
        self.assertEqual(
            new_response["incident_context"]["incident"],
            "phishing",
        )

    def test_roman_urdu_otp_follow_up_keeps_context(self):
        first_response = get_assistant_response(
            "Maine apna Easypaisa OTP bata diya."
        )

        follow_up = get_contextual_response(
            "Ab pehle kya karun?",
            first_response,
        )

        self.assertEqual(
            follow_up["category"],
            "OTP and Password Safety",
        )
        self.assertIn(
            "Easypaisa",
            follow_up["steps"][0],
        )

    def test_negative_reply_is_handled_correctly(self):
        first_response = get_assistant_response(
            "Someone is asking me to share my OTP."
        )

        follow_up = get_contextual_response(
            "No",
            first_response,
        )

        self.assertEqual(
            follow_up["title"],
            "You did the right thing by not sharing the code",
        )

    def test_word_know_is_not_treated_as_negative_reply(self):
        first_response = get_assistant_response(
            "Someone is asking me to share my OTP."
        )

        follow_up = get_contextual_response(
            "I know what happened.",
            first_response,
        )

        self.assertNotEqual(
            follow_up["title"],
            "You did the right thing by not sharing the code",
        )



if __name__ == "__main__":
    unittest.main()
