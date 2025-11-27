import unittest
import json
from web_app import app

class TestWebApp(unittest.TestCase):
    def setUp(self):
        self.app = app.test_client()
        self.app.testing = True

    def test_generate_wallet(self):
        response = self.app.post('/api/generate')
        data = json.loads(response.data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data['status'], 'success')
        self.assertIn('private_key', data)
        self.assertIn('public_key', data)
        self.assertIn('address', data)
        self.assertTrue(data['address'].startswith('0x'))

    def test_sign_and_verify(self):
        # 1. Generate
        gen_res = self.app.post('/api/generate')
        gen_data = json.loads(gen_res.data)
        private_key = gen_data['private_key']
        public_key = gen_data['public_key']
        
        # 2. Sign
        message = "Test Message"
        sign_res = self.app.post('/api/sign', 
                                 data=json.dumps({'private_key': private_key, 'message': message}),
                                 content_type='application/json')
        sign_data = json.loads(sign_res.data)
        self.assertEqual(sign_res.status_code, 200)
        self.assertEqual(sign_data['status'], 'success')
        signature = sign_data['signature']
        
        # 3. Verify
        verify_res = self.app.post('/api/verify',
                                   data=json.dumps({'public_key': public_key, 'message': message, 'signature': signature}),
                                   content_type='application/json')
        verify_data = json.loads(verify_res.data)
        self.assertEqual(verify_res.status_code, 200)
        self.assertEqual(verify_data['status'], 'success')
        self.assertTrue(verify_data['valid'])

if __name__ == '__main__':
    unittest.main()
