import { useState, useRef } from 'react';
import { Video, Send, Paperclip, User } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Card } from '@/components/ui/card';
import { ScrollArea } from '@/components/ui/scroll-area';
import { scanContent } from '@/utils/securityDetection';
import { toast } from 'sonner';

interface Message {
  id: string;
  sender: 'Employee' | 'Client';
  content: string;
  timestamp: Date;
  isFile?: boolean;
  fileName?: string;
  sanitized?: boolean;
  originalThreat?: string;
}

interface MeetingInterfaceProps {
  safeMode: boolean;
  onAnomaly: (anomaly: {
    id: string;
    timestamp: Date;
    threatType: string;
    details: string;
    sender: string;
  }) => void;
}

export const MeetingInterface = ({ safeMode, onAnomaly }: MeetingInterfaceProps) => {
  const [messages, setMessages] = useState<Message[]>([]);
  const [inputText, setInputText] = useState('');
  const [currentSender, setCurrentSender] = useState<'Employee' | 'Client'>('Employee');
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleSendMessage = () => {
    if (!inputText.trim()) return;

    const scanResult = scanContent(inputText);

    if (!scanResult.isSafe && safeMode) {
      // Log anomaly
      onAnomaly({
        id: Date.now().toString(),
        timestamp: new Date(),
        threatType: scanResult.threatType!,
        details: scanResult.details || 'Threat detected and neutralized',
        sender: currentSender,
      });

      // For blocked content (Base64), don't send
      if (scanResult.threatType?.includes('Base64') || scanResult.threatType?.includes('Hash') || scanResult.threatType?.includes('Encoded')) {
        toast.error(`Message blocked: ${scanResult.threatType}`);
        setInputText('');
        return;
      }

      // For sanitized content, send the cleaned version
      const newMessage: Message = {
        id: Date.now().toString(),
        sender: currentSender,
        content: scanResult.sanitizedContent || inputText,
        timestamp: new Date(),
        sanitized: true,
        originalThreat: scanResult.threatType,
      };

      setMessages((prev) => [...prev, newMessage]);
      toast.warning(`Threat neutralized: ${scanResult.threatType}`);
    } else if (!scanResult.isSafe && !safeMode) {
      // In unsafe mode, send as-is but don't log
      const newMessage: Message = {
        id: Date.now().toString(),
        sender: currentSender,
        content: inputText,
        timestamp: new Date(),
      };
      setMessages((prev) => [...prev, newMessage]);
    } else {
      // Safe content
      const newMessage: Message = {
        id: Date.now().toString(),
        sender: currentSender,
        content: inputText,
        timestamp: new Date(),
      };
      setMessages((prev) => [...prev, newMessage]);
    }

    setInputText('');
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const scanResult = scanContent('', file);

    if (!scanResult.isSafe && safeMode) {
      onAnomaly({
        id: Date.now().toString(),
        timestamp: new Date(),
        threatType: scanResult.threatType!,
        details: scanResult.details || 'File threat detected',
        sender: currentSender,
      });

      toast.error(`File blocked: ${scanResult.threatType}`);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      return;
    }

    const newMessage: Message = {
      id: Date.now().toString(),
      sender: currentSender,
      content: file.name,
      timestamp: new Date(),
      isFile: true,
      fileName: file.name,
    };

    setMessages((prev) => [...prev, newMessage]);
    toast.success('File uploaded successfully');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  return (
    <div className="h-screen flex flex-col bg-background overflow-hidden">
      {/* Video Section */}
      <div className="grid grid-cols-2 gap-4 p-4 bg-card border-b border-border flex-shrink-0">
        <Card className="aspect-video bg-secondary flex items-center justify-center relative overflow-hidden">
          <div className="absolute inset-0 bg-gradient-to-br from-primary/20 to-transparent"></div>
          <div className="relative z-10 text-center">
            <User className="w-16 h-16 mx-auto mb-2 text-primary" />
            <p className="font-bold text-foreground">Cyphex Employee</p>
            <div className="flex items-center justify-center gap-1 mt-2">
              <div className="w-2 h-2 bg-cyber-safe rounded-full animate-pulse"></div>
              <span className="text-xs text-muted-foreground">Active</span>
            </div>
          </div>
        </Card>

        <Card className="aspect-video bg-secondary flex items-center justify-center relative overflow-hidden">
          <div className="absolute inset-0 bg-gradient-to-br from-accent/20 to-transparent"></div>
          <div className="relative z-10 text-center">
            <User className="w-16 h-16 mx-auto mb-2 text-accent" />
            <p className="font-bold text-foreground">Client</p>
            <div className="flex items-center justify-center gap-1 mt-2">
              <div className="w-2 h-2 bg-cyber-safe rounded-full animate-pulse"></div>
              <span className="text-xs text-muted-foreground">Active</span>
            </div>
          </div>
        </Card>
      </div>

      {/* Chat Section */}
      <div className="flex-1 flex flex-col p-4 min-h-0 overflow-hidden">
        <h3 className="text-lg font-bold text-foreground mb-4 flex-shrink-0">Meeting Chat</h3>
        <ScrollArea className="flex-1 pr-4 mb-4 overflow-y-auto">
          <div className="space-y-3">
            {messages.map((message) => (
              <div
                key={message.id}
                className={`flex ${message.sender === 'Employee' ? 'justify-start' : 'justify-end'}`}
              >
                <Card
                  className={`max-w-[70%] p-3 ${
                    message.sender === 'Employee'
                      ? 'bg-primary/10 border-primary/30'
                      : 'bg-accent/10 border-accent/30'
                  }`}
                >
                  <div className="flex items-center gap-2 mb-1">
                    <span className="font-semibold text-sm text-foreground">{message.sender}</span>
                    <span className="text-xs text-muted-foreground">
                      {message.timestamp.toLocaleTimeString()}
                    </span>
                  </div>
                  {message.isFile ? (
                    <div className="flex items-center gap-2 text-sm text-foreground">
                      <Paperclip className="w-4 h-4" />
                      <span>{message.fileName}</span>
                    </div>
                  ) : (
                    <p className="text-sm text-foreground break-words">{message.content}</p>
                  )}
                </Card>
              </div>
            ))}
          </div>
        </ScrollArea>

        {/* Input Section */}
        <div className="space-y-2 flex-shrink-0">
          <div className="flex gap-2">
            <Button
              variant={currentSender === 'Employee' ? 'default' : 'outline'}
              size="sm"
              onClick={() => setCurrentSender('Employee')}
              className={currentSender === 'Employee' ? 'bg-primary text-primary-foreground' : ''}
            >
              Send as Employee
            </Button>
            <Button
              variant={currentSender === 'Client' ? 'default' : 'outline'}
              size="sm"
              onClick={() => setCurrentSender('Client')}
              className={currentSender === 'Client' ? 'bg-accent text-accent-foreground' : ''}
            >
              Send as Client
            </Button>
          </div>

          <div className="flex gap-2">
            <Input
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              onKeyPress={(e) => e.key === 'Enter' && handleSendMessage()}
              placeholder="Type your message..."
              className="flex-1 bg-secondary border-border text-foreground"
            />
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileUpload}
              className="hidden"
            />
            <Button
              variant="outline"
              size="icon"
              onClick={() => fileInputRef.current?.click()}
              className="border-border"
            >
              <Paperclip className="w-5 h-5" />
            </Button>
            <Button onClick={handleSendMessage} className="bg-primary text-primary-foreground">
              <Send className="w-5 h-5" />
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};
