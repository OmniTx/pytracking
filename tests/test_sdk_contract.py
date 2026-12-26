import pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
class SdkContractTests(unittest.TestCase):
    def test_datalayer_contract_and_alias(self):
        js = (ROOT/"static/pytracking.js").read_text()
        for key in ("pt_value","pt_currency","pt_items","pt_transaction_id","pt_user_id","pt_begin_checkout","pt_checkout" if False else "ecommerce"):
            self.assertIn(key, js)
        self.assertIn('alias.event = "pt_begin_checkout"', js)
    def test_phone_normalization_bd(self):
        js = (ROOT/"static/pytracking.js").read_text()
        self.assertIn('"880" + digits.slice(1)', js)
        self.assertNotIn('return (raw.charAt(0)', js)
    def test_php_guards_and_masking(self):
        php = (ROOT/"integrations/woocommerce/pytracking-woocommerce.php").read_text()
        self.assertIn("current_user_can('manage_options')", php)
        self.assertIn("leave blank to keep", php)
        self.assertIn("is_checkout_pay_page", php)
        self.assertIn("'blocking' => true", php)
        self.assertIn("wp_remote_retrieve_response_code", php)
if __name__ == "__main__": unittest.main()
