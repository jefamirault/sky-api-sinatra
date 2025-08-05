require 'sinatra'
require 'net/http'
require 'uri'
require 'byebug'
require 'json'
require 'haml'
require 'logger'
require 'dotenv'
Dotenv.load

HOST_PATH =            ENV['HOST_PATH']
WRITE_DIRECTORY =      ENV['WRITE_DIRECTORY']
APP_DIRECTORY =        ENV['APP_DIRECTORY']
APP_ID =               ENV['APP_ID']
APP_SECRET =           ENV['APP_SECRET']
ENCODED_STRING =       ENV['ENCODED_STRING']
# ENCODED_STRING = Base64.strict_encode64(APP_ID + ':' + APP_SECRET)
API_SUBSCRIPTION_KEY = ENV['API_SUBSCRIPTION_KEY']
REDIRECT_URI =         ENV['REDIRECT_URI']
SUBPATH =              ENV['SUBPATH']
ENVIRONMENT =          ENV['ENVIRONMENT']

AUTHORIZED_KEYS = JSON.parse(File.read("#{APP_DIRECTORY}/clients.json"))

LOG = {
  'system' => Logger.new("#{APP_DIRECTORY}/log/#{ENVIRONMENT}.txt")
}
AUTHORIZED_KEYS.each do |client, key|
  log_path = "#{APP_DIRECTORY}/log/#{client}.txt"
  LOG['system'].info "Authorized Client: #{client} - Log output to #{log_path}"
  LOG[client] = Logger.new(log_path)
end

@client = nil

def read_object(filename)
  filepath = "#{WRITE_DIRECTORY}/#{filename}"
  if File.file?(filepath)
    File.open(filepath) do |f|
      @object = Marshal.load(f)
    end
    @object
  else
    nil
  end
end
def write_object(object, filename)
  filepath = "#{WRITE_DIRECTORY}/#{filename}"
  puts "Writing to #{filepath}..."
  File.open(filepath, 'w+') do |f|
    Marshal.dump(object, f)
  end
end

def path(route = '')
  if Object.const_defined?('SUBPATH')
    "#{SUBPATH}/#{route}"
  else
    "/#{route}"
  end
end

set :environment, ENVIRONMENT.to_sym

get '/' do
  expiry = read_object 'access_expiry'
  user = read_object 'user'
  access_token = read_object 'access_token'
  refresh_token = read_object 'refresh_token'
  haml :index, locals: { user: user, expiry: expiry, access_token: access_token, refresh_token: refresh_token }
end

get '/oauth2/callback' do
  authorization_code = params['code']

  uri = URI.parse("https://oauth2.sky.blackbaud.com/token")

  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = true

  request = Net::HTTP::Post.new(uri.request_uri)
  request.set_form_data({grant_type: "authorization_code", code: authorization_code, redirect_uri: REDIRECT_URI})

  request["Authorization"] = "Basic #{ENCODED_STRING}"
  request["Content-Type"] = "application/x-www-form-urlencoded"

  response = http.request(request)

  if response.code == '200'
    json = JSON.parse response.body

    write_object json['email'], 'user'
    write_object json['access_token'], 'access_token'
    write_object Time.now + 3600, 'access_expiry'
    write_object json['refresh_token'], 'refresh_token'

    puts "User #{json['email']} successfully authenticated."
    LOG['system'].info "User #{json['email']} successfully authenticated."
  end

  status response.code

  # redirect path
  response.body
end

# get '/force_refresh' do
#   LOG.info 'User manually forcing token refresh'
#   attempt_token_refresh
#   redirect path
# end
#
# get '/forget_access_token' do
#   write_object nil, 'access_expiry'
#   write_object nil, 'access_token'
#   LOG.info 'User manually forgetting access token'
#   redirect path
# end
# get '/forget_refresh_token' do
#   write_object nil, 'refresh_token'
#   LOG.info 'User manually forgetting refresh token'
#   redirect path
# end

get '/api/*' do
  route = params['splat'][0]
  parameters = params.except('splat').map do |param, value|
    "#{param}=#{value}"
  end.join '&'
  unless authorize(params['key'])
    halt 401, "<h1>Authorization Failed</h1><p>This event has been logged at #{Time.now}. Please contact your administrator.</p>"
  end
  params.delete 'key'

  unless parameters.empty?
    route = "#{route}?#{parameters}"
  end

  uri = URI.parse("https://api.sky.blackbaud.com/school/v1/#{route}")
  LOG[@client].info "GET #{uri}"
  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = true

  request = Net::HTTP::Get.new(uri.request_uri)

  expiry = read_object 'access_expiry'
  if expiry.nil?
    redirect path
  elsif expiry < Time.now
    attempt_token_refresh
  end
  access_token = read_object 'access_token'

  request['Authorization'] = "Bearer #{access_token}"
  request['Bb-Api-Subscription-Key'] = API_SUBSCRIPTION_KEY

  response = http.request(request)

  status response.code

  response.body
end

private

def attempt_token_refresh
  refresh_token = read_object 'refresh_token'

  uri = URI.parse('https://oauth2.sky.blackbaud.com/token')

  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = true

  request = Net::HTTP::Post.new(uri.request_uri)
  request.set_form_data({grant_type: 'refresh_token', refresh_token: refresh_token, redirect_uri: REDIRECT_URI})

  request['Authorization'] = "Basic #{ENCODED_STRING}"
  request['Content-Type'] = "application/x-www-form-urlencoded"

  response = http.request(request)

  if response.code == '200'
    json = JSON.parse response.body

    write_object json['email'], 'user'
    write_object json['access_token'], 'access_token'
    write_object Time.now + 3600, 'access_expiry'
    write_object json['refresh_token'], 'refresh_token'

    puts "Tokens for #{json['email']} have been refreshed."
    LOG['system'].info "Tokens for #{json['email']} have been refreshed."
  end

  status response.code

  response
end

def authorize(key)
  client = AUTHORIZED_KEYS.key key
  if client
    @client = client
    puts "Authorized request from #{client} at #{Time.now}"
    LOG[@client].info "Authorized request from #{client} at #{Time.now}"
    true
  else
    @client = nil
    puts "Request denied with key: #{key}"
    LOG[@system].warn "Request denied with key: #{key}"
    false
  end
end
