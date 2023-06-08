# encoding: utf-8

require 'spec_helper'

describe Client do
  subject { Client.new }

  describe '#get' do
    describe 'with separated answer' do
      it 'should return correct mcode and payload' do
        answer = subject.get('/separate', 'coap.me')
        expect(answer.mcode).to eq([2, 5])
        expect(answer.payload).to eq('That took a long time')
      end
    end
  end

  describe 'modifying methods' do
    subject { Client.new(max_payload: 512) }

    let(:host) { 'coap.me' }
    let(:payload) { Faker::Lorem.paragraphs(5).join("\n") }
    let(:payload_utf8) { '♥' + payload }

    describe '#post' do
      describe 'with block1 option' do
        describe 'creating resource' do
          it 'should work with ASCII payload' do
            answer = subject.post('/large-create', host, nil, payload)
            expect(answer.mcode).to eq([2, 1])

            answer = subject.get('/large-create', host)
            expect(answer.mcode).to eq([2, 5])
            expect(answer.payload).to eq(payload)
          end

          it 'should set the content-format' do
            answer = subject.post('/large-create', host, nil, payload,
                                  {:content_format => 836 } # "application/voucher-cose+cbor"
                                  )

            expect(answer.mcode).to eq([2, 1])
          end

          it 'should work with UTF8 payload' do
            answer = subject.post('/large-create', host, nil, payload_utf8)
            expect(answer.mcode).to eq([2, 1])

            answer = subject.get('/large-create', host)
            expect(answer.mcode).to eq([2, 5])
            expect(answer.payload.force_encoding('utf-8')).to eq(payload_utf8)
          end
        end
      end
    end

    describe '#put' do
      describe 'with block1 option' do
        describe 'updating resource' do
          it 'should work with ASCII payload' do
            answer = subject.put('/large-update', host, nil, payload)
            expect(answer.mcode).to eq([2, 4])

            answer = subject.get('/large-update', host)
            expect(answer.mcode).to eq([2, 5])
            expect(answer.payload).to eq(payload)
          end
        end
      end
    end
  end

  describe '#observe' do
    before do
      @answers = []

      @t1 = Thread.start do
        subject.observe \
          '/time', 'test.libcoap.net', nil,
          ->(s, m) { @answers << m }
      end

      Timeout.timeout(12) do
        sleep 0.25 while !(@answers.size > 2)
      end
    end

    it 'should receive updates' do
      expect(@answers.size).to be > 2
    end

    after do
      @t1.kill
    end
  end
end
